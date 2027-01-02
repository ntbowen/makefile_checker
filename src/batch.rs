//! Non-interactive batch mode: `makefile_checker --apply`.
//!
//! Scans the configured (or `--path`-given) trees, checks upstreams in
//! parallel, and writes every actionable update without prompting.  The
//! write semantics are exactly those of interactive mode — the hash/commit
//! fetch helpers and MakefileUpdate construction are shared verbatim.

use anyhow::Result;
use colored::Colorize;
use futures::stream::{self, StreamExt};
use std::sync::Arc;

use crate::config::{Config, PkgRule};
use crate::interactive::{fetch_tracked_commit, fetch_update_hash, HashFetch};
use crate::makefile_parser::{find_makefiles, parse_makefile};
use crate::makefile_updater::{update_makefile, MakefileUpdate};
use crate::reporter::CheckResult;
use crate::upstream::UpstreamChecker;

pub struct BatchOptions {
    pub paths: Vec<String>,
    pub pkgs: Vec<String>,
    pub dry_run: bool,
}

pub async fn run(opts: BatchOptions) -> Result<()> {
    let config = Config::load();

    let paths = if opts.paths.is_empty() {
        config.search_paths.clone()
    } else {
        opts.paths.clone()
    };

    let makefiles = find_makefiles(&paths, &config.skip_patterns);
    println!("found {} Makefiles", makefiles.len());

    let mut parsed_list = Vec::new();
    for path in &makefiles {
        if let Ok(Some(p)) = parse_makefile(path) {
            parsed_list.push(p);
        }
    }
    println!("parsed {} valid packages", parsed_list.len());

    // Static lint: half-done version bumps leave the artifact ref pointing at
    // a different upstream version than PKG_VERSION claims (avahi declared
    // 0.9-rc5 while downloading rc4).  Purely local — runs before networking.
    for p in &parsed_list {
        if let Some((ref_ver, eff_ver)) =
            crate::upstream::UpstreamChecker::artifact_version_inconsistency(p)
        {
            println!(
                "  \u{26a0} {}: artifact ref version {} disagrees with PKG_VERSION {} — half-done bump, package internally inconsistent",
                p.pkg_name, ref_ver, eff_ver
            );
        }
    }

    // --pkg filter (exact match on pkg_name or folder name)
    if !opts.pkgs.is_empty() {
        let want: std::collections::HashSet<&str> =
            opts.pkgs.iter().map(|s| s.as_str()).collect();
        parsed_list.retain(|p| {
            want.contains(p.pkg_name.as_str()) || want.contains(p.folder_name.as_str())
        });
        println!("filtered to {} package(s) by --pkg", parsed_list.len());
    }

    let skip_pkgs: std::collections::HashSet<String> =
        config.skip_packages.iter().cloned().collect();
    parsed_list.retain(|p| !skip_pkgs.contains(&p.pkg_name));

    if parsed_list.is_empty() {
        println!("nothing to check");
        return Ok(());
    }

    // ── Parallel upstream check — identical semantics to interactive mode ──
    let checker = Arc::new(UpstreamChecker::new(
        config.github_token.as_deref(),
        config.timeout_secs,
        config.retry_times,
    )?);
    let pkg_rules = Arc::new(config.pkg_rules.clone());
    let concurrency = config.parallel_jobs;
    let global_prerelease = config.include_prerelease;
    let empty_rule = Arc::new(PkgRule {
        include_prerelease: global_prerelease,
        ..PkgRule::default()
    });

    println!("checking {} packages upstream...", parsed_list.len());
    let results: Vec<CheckResult> = stream::iter(parsed_list.into_iter())
        .map(|parsed| {
            let checker = Arc::clone(&checker);
            let rules = Arc::clone(&pkg_rules);
            let rule = rules
                .get(&parsed.pkg_name)
                .map(|r| {
                    let mut merged = r.clone();
                    if !merged.include_prerelease {
                        merged.include_prerelease = global_prerelease;
                    }
                    Arc::new(merged)
                })
                .unwrap_or_else(|| Arc::clone(&empty_rule));
            async move {
                let upstream = checker.check(&parsed, &rule).await;
                CheckResult { parsed, upstream }
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    // ── Select actionable packages ────────────────────────────────────────
    // Same definition as interactive mode's writeable set: a version/write
    // field exists, or a structural transformation is offered, or a hash
    // mismatch was verified, or a stale companion variable is repairable.
    let chosen: Vec<&CheckResult> = results
        .iter()
        .filter(|r| {
            let info = &r.upstream;
            let writeable = info.write_pkg_version.is_some()
                || info.write_pkg_real_version.is_some()
                || info.write_pkg_source_version.is_some()
                || info.write_pkg_src_version.is_some()
                || info.write_pkg_source_date.is_some()
                || info.write_pkg_git_short_commit.is_some()
                || info.write_pkg_md5sum.is_some()
                || info.write_go_version_patch.is_some()
                || info.introduce_real_version.is_some();
            let outdated = info.is_outdated == Some(true);
            let hash_repair = info.hash_mismatch == Some(true);
            (outdated && writeable) || hash_repair || (writeable && !outdated && repair_only(info))
        })
        .collect();

    if chosen.is_empty() {
        println!("nothing actionable — all packages up to date or unwriteable");
        return Ok(());
    }
    println!("{} actionable package(s)", chosen.len());

    // ── Fetch hash/commit + apply updates ─────────────────────────────────
    let dl_path = config.dl_path.as_deref();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    let mut skip_count = 0usize;

    for r in &chosen {
        let info = &r.upstream;
        let pkg = &r.parsed.folder_name;
        let parsed = &r.parsed;

        // Companion commit for commit-tracked packages
        let commit = match fetch_tracked_commit(&checker, parsed, info).await {
            Ok(c) => c,
            Err(e) => {
                println!("  {} {} commit fetch failed: {:#}", "✗".red(), pkg, e);
                err_count += 1;
                continue;
            }
        };

        // Artifact hash — required when the artifact identity changes or a
        // hash repair is due.  A fetch failure must never write a version
        // bump without its hash: the Makefile would be broken either way,
        // so the whole package is skipped.
        let hash_outcome = match fetch_update_hash(&checker, parsed, info, dl_path).await {
            Ok(h) => h,
            Err(e) => {
                println!("  {} {} hash fetch failed: {:#}", "✗".red(), pkg, e);
                err_count += 1;
                continue;
            }
        };

        let (mut pkg_hash, mut pkg_mirror_hash) = (None, None);
        match &hash_outcome {
            HashFetch::Done { key, hash, .. } => {
                if key.starts_with("mirror:") {
                    pkg_mirror_hash = Some(hash.clone());
                } else {
                    pkg_hash = Some(hash.clone());
                }
            }
            HashFetch::Skip(_) => {}
        }

        let write_sv = commit.or_else(|| info.write_pkg_source_version.clone());

        let upd = MakefileUpdate {
            pkg_version: info.write_pkg_version.clone(),
            pkg_src_version: info.write_pkg_src_version.clone(),
            pkg_source_version: write_sv,
            pkg_source_date: info.write_pkg_source_date.clone(),
            pkg_hash,
            pkg_git_short_commit: info.write_pkg_git_short_commit.clone(),
            pkg_md5sum: info.write_pkg_md5sum.clone(),
            pkg_mirror_hash,
            pkg_real_version: info.write_pkg_real_version.clone(),
            introduce_real_version: info.introduce_real_version.clone(),
            go_version_patch: info.write_go_version_patch.clone(),
            go_version_rc: info.write_go_version_rc.clone(),
        };

        // Nothing safe to write?
        let has_write = upd.pkg_version.is_some()
            || upd.pkg_src_version.is_some()
            || upd.pkg_source_version.is_some()
            || upd.pkg_git_short_commit.is_some()
            || upd.pkg_real_version.is_some()
            || upd.introduce_real_version.is_some()
            || upd.go_version_patch.is_some()
            || upd.pkg_hash.is_some()
            || upd.pkg_mirror_hash.is_some()
            || upd.pkg_md5sum.is_some()
            || upd.pkg_source_date.is_some();
        if !has_write {
            println!("  {} {} nothing writeable", "–".dimmed(), pkg);
            skip_count += 1;
            continue;
        }

        let version_desc = info
            .latest_version
            .as_deref()
            .unwrap_or("-")
            .to_string();

        if opts.dry_run {
            println!(
                "  {} {} would update → {} {}",
                "○".yellow(),
                pkg,
                version_desc,
                describe_update(&upd)
            );
            continue;
        }

        match update_makefile(&r.parsed.path, &upd) {
            Ok(changed) if !changed.is_empty() => {
                println!(
                    "  {} {} → {} ({})",
                    "✓".green(),
                    pkg,
                    version_desc,
                    changed.join(", ")
                );
                ok_count += 1;
            }
            Ok(_) => {
                println!("  {} {} no change applied", "–".dimmed(), pkg);
                skip_count += 1;
            }
            Err(e) => {
                println!("  {} {} write failed: {:#}", "✗".red(), pkg, e);
                err_count += 1;
            }
        }
    }

    println!();
    println!(
        "done: {} updated, {} skipped, {} errors{}",
        ok_count,
        skip_count,
        err_count,
        if opts.dry_run { " (dry run)" } else { "" },
    );
    if err_count > 0 {
        anyhow::bail!("{} package(s) failed", err_count);
    }
    Ok(())
}

/// True when the write fields represent a repair of stale companion
/// variables rather than a version bump (those are applied even when the
/// version itself is current).
fn repair_only(info: &crate::upstream::UpstreamInfo) -> bool {
    info.write_pkg_git_short_commit.is_some()
        || info.write_pkg_src_version.is_some()
        || info.introduce_real_version.is_some()
}

fn describe_update(upd: &MakefileUpdate) -> String {
    let mut parts = Vec::new();
    if let Some(v) = &upd.pkg_version {
        parts.push(format!("PKG_VERSION={}", v));
    }
    if let Some(v) = &upd.pkg_real_version {
        parts.push(format!("PKG_REAL_VERSION={}", v));
    }
    if upd.introduce_real_version.is_some() {
        parts.push("introduce REAL_VERSION split".to_string());
    }
    if let Some(v) = &upd.go_version_patch {
        parts.push(format!("GO_VERSION_PATCH={}", v));
    }
    if let Some(v) = &upd.pkg_source_version {
        parts.push(format!("PKG_SOURCE_VERSION={}", &v[..v.len().min(12)]));
    }
    if upd.pkg_hash.is_some() {
        parts.push("PKG_HASH".to_string());
    }
    if upd.pkg_mirror_hash.is_some() {
        parts.push("PKG_MIRROR_HASH".to_string());
    }
    format!("({})", parts.join(", "))
}

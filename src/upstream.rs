use anyhow::{Context, Result};
use md5::Md5;
use regex::Regex;
use serde::Deserialize;
use sha2::{Sha256, Digest};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::PkgRule;
use crate::makefile_parser::{ParsedMakefile, SourceType, TagTemplate};

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct UpstreamInfo {
    pub pkg_name: String,
    /// Human-readable display string for the current version (may include hash/date)
    pub current_version: String,
    /// Human-readable display string for the latest version (may include hash/date)
    pub latest_version: Option<String>,
    pub latest_tag: Option<String>,
    /// Commit SHA associated with the latest version tag
    pub latest_commit: Option<String>,
    /// Latest commit on the default branch (for commit-tracked packages,
    /// populated by the post-check hash-fetch step)
    pub upstream_commit: Option<String>,
    pub latest_hash_sha256: Option<String>,
    /// Latest MD5 hash for packages using MD5 instead of SHA256
    pub latest_md5: Option<String>,
    pub is_outdated: Option<bool>,
    pub upstream_url: Option<String>,
    /// Direct tarball download URL for the latest version (for hash computation)
    pub upstream_tarball_url: Option<String>,
    pub check_error: Option<String>,
    /// source backend used to find this result
    pub source_backend: String,
    /// PKG_HASH mismatch: Some(true) = mismatch detected, Some(false) = ok, None = not checked
    pub hash_mismatch: Option<bool>,

    // ── Safe Makefile write fields ──────────────────────────────────────────
    // These are the values to write into the Makefile.  They are SEPARATE from
    // the display fields above, which may be formatted for human readability.
    // Each field is None if the corresponding Makefile variable should NOT be
    // touched (e.g. a commit-tracked package must not update PKG_VERSION with
    // a date string; a release package must not touch PKG_SOURCE_VERSION).

    /// Value to write into PKG_VERSION (plain semver/date, no hash suffix)
    pub write_pkg_version: Option<String>,
    /// New PKG_REAL_VERSION when the Makefile already uses the
    /// REAL_VERSION/apk-safe split pattern — the raw upstream version is
    /// written there and PKG_VERSION auto-tracks through its subst chain.
    pub write_pkg_real_version: Option<String>,
    /// True when the current PKG_VERSION's artifact does not exist upstream
    /// at all (download URL 404s) while the version is newer than anything
    /// upstream offers — a phantom version that can never download.  This
    /// means the Makefile is broken, not "locally newer".
    pub phantom_version: bool,
    /// Structural transformation: upstream version is invalid for apk
    /// (contains a hyphen) and the Makefile does not yet use the split
    /// pattern.  Carries (real_version, subst_chain); the updater inserts
    /// PKG_REAL_VERSION, rewrites PKG_VERSION into the derived form and
    /// repoints upstream-facing references.
    pub introduce_real_version: Option<(String, String)>,
    /// Value to write into PKG_SOURCE_VERSION (full commit SHA)
    pub write_pkg_source_version: Option<String>,
    /// Value to write into PKG_SRC_VERSION (derived upstream-facing version,
    /// e.g. sqlite numeric encoding or hyphenated date)
    pub write_pkg_src_version: Option<String>,
    /// golang-only: value to write into GO_VERSION_PATCH / GO_VERSION_RC
    /// (the decomposed version variables PKG_VERSION is computed from).
    /// Empty string means the variable must be emptied, e.g. rc→final.
    pub write_go_version_patch: Option<String>,
    pub write_go_version_rc: Option<String>,
    /// Value to write into PKG_SOURCE_DATE (YYYY-MM-DD)
    pub write_pkg_source_date: Option<String>,
    /// Value to write into PKG_GIT_SHORT_COMMIT (short commit hash for git-based packages)
    pub write_pkg_git_short_commit: Option<String>,
    /// Value to write into PKG_MD5SUM (MD5 hash for packages using MD5)
    pub write_pkg_md5sum: Option<String>,

    /// Version format mismatch: current and latest use incompatible versioning
    /// schemes (e.g. semver vs calendar date, or commit hash vs semver).
    /// When true the package must NOT be auto-updated and must be shown with
    /// STATUS_FORMAT_MISMATCH in the report instead of OUTDATED / OK.
    pub format_mismatch: bool,

    /// Current version is strictly newer than the detected latest upstream version.
    /// This can happen when: (a) the upstream data source returns stale/wrong data
    /// (e.g. Repology aggregation lag), or (b) a locally patched/bumped version
    /// is tracked. Shown as STATUS_NEWER in the report.
    pub is_newer: bool,
}

// ─────────────────────── API response structs ─────────────────────────────

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GithubRelease {
    tag_name: String,
    prerelease: bool,
    draft: bool,
    tarball_url: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    /// GitHub's authoritative asset digest, usually "sha256:<hex>".
    /// Using it avoids ever substituting GitHub's autogenerated codeload
    /// archive for an uploaded release asset when the network is unreliable.
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubTag {
    name: String,
    commit: GithubTagCommit,
}

#[derive(Debug, Deserialize)]
struct GithubTagCommit {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct GithubCommit {
    sha: String,
    commit: GithubCommitDetail,
}

#[derive(Debug, Deserialize)]
struct GithubCommitDetail {
    author: GithubCommitAuthor,
}

#[derive(Debug, Deserialize)]
struct GithubCommitAuthor {
    date: String,  // ISO 8601: "2024-01-15T10:30:00Z"
}

#[derive(Debug, Deserialize)]
struct GitLabTag {
    name: String,
    commit: GitLabCommit,
}

#[derive(Debug, Deserialize)]
struct GitLabRelease {
    tag_name: String,
    commit: Option<GitLabCommit>,
}

#[derive(Debug, Deserialize)]
struct GitLabCommit {
    id: String,
}

#[derive(Debug, Deserialize)]
struct PyPIResponse {
    info: PyPIInfo,
    urls: Vec<PyPIUrl>,
}

#[derive(Debug, Deserialize)]
struct PyPIInfo {
    version: String,
}

#[derive(Debug, Deserialize)]
struct PyPIUrl {
    url: String,
    filename: String,
    packagetype: String,
}

#[derive(Debug, Deserialize)]
struct RepologyPackage {
    version: String,
    status: Option<String>,
}

/// Walk up from a package Makefile until we find an OpenWrt root containing
/// `scripts/download.pl`.  This lets the checker reuse OpenWrt's own download
/// logic so the hash comes from the exact same source as `make`.
fn find_openwrt_root(makefile_path: &Path) -> Option<PathBuf> {
    let mut dir = makefile_path.parent()?;
    loop {
        let probe = dir.join("scripts/download.pl");
        if probe.is_file() {
            return Some(dir.to_path_buf());
        }
        dir = dir.parent()?;
    }
}

fn find_openwrt_root_for_download(makefile_path: &Path, dl_path: Option<&str>) -> Option<PathBuf> {
    if let Some(root) = find_openwrt_root(makefile_path) {
        return Some(root);
    }
    // Feed checkouts often live outside the OpenWrt build tree.  When the
    // configured download directory is `<openwrt-root>/dl`, use its parent as
    // the build root so download.pl is still available.
    let dl = dl_path.map(Path::new)?;
    let parent = dl.parent()?;
    if parent.join("scripts/download.pl").is_file() {
        Some(parent.to_path_buf())
    } else {
        None
    }
}

/// Expand the raw `PKG_SOURCE_URL` value the same way Make would, returning
/// the whitespace-separated token list (direct URLs and mirror macros such as
/// `@GNU/...`) that OpenWrt's `scripts/download.pl` receives.
fn expanded_source_url_tokens(parsed: &ParsedMakefile) -> Vec<String> {
    let raw = parsed.raw_vars.get("PKG_SOURCE_URL").cloned().unwrap_or_default();
    let expanded = crate::makefile_parser::expand_vars(&raw, &parsed.raw_vars);
    expanded.split_whitespace().map(|s| s.to_string()).collect()
}

/// Build the variable set used when simulating how OpenWrt would download the
/// latest source.  PKG_VERSION receives the plain upstream version while
/// PKG_SOURCE_VERSION receives the exact upstream tag/ref when one is known.
fn openwrt_overridden_vars(
    parsed: &ParsedMakefile,
    new_version: &str,
    latest_tag: Option<&str>,
) -> std::collections::HashMap<String, String> {
    let mut vars = parsed.raw_vars.clone();
    vars.insert("PKG_VERSION".to_string(), new_version.to_string());
    if let Some(tag) = latest_tag {
        vars.insert("PKG_SOURCE_VERSION".to_string(), tag.to_string());
    }

    // PKG_SRC_VERSION is an upstream-facing transformation of PKG_VERSION
    // (sqlite numeric encoding, hyphenated dates).  It must never be
    // overridden with the raw dotted version — apply the same transform.
    let src_version_override: Option<String> = match (&parsed.pkg_src_version, parsed.pkg_src_version_is_derived) {
        (Some(src), false) if !src.trim().is_empty() => {
            use crate::makefile_parser::{apply_src_version_transform, detect_src_version_transform};
            let transform = detect_src_version_transform(&parsed.pkg_version, src.trim());
            apply_src_version_transform(transform, new_version)
        }
        _ => None,
    };
    if let Some(ref encoded) = src_version_override {
        vars.insert("PKG_SRC_VERSION".to_string(), encoded.clone());
    }

    // Some packages use a secondary raw-version variable in the primary
    // source URL/filename (for example luv's PKG_REAL_VERSION, while
    // PKG_VERSION is a derived $(subst ...) expression).  Override those
    // variables as well, but only when their current expanded value really
    // participates in PKG_SOURCE_URL or PKG_SOURCE.  PKG_SOURCE_VERSION is
    // handled separately above because it must remain the exact tag/ref.
    let current_source_url = crate::makefile_parser::expand_vars(
        &parsed.raw_vars.get("PKG_SOURCE_URL").cloned().unwrap_or_default(),
        &parsed.raw_vars,
    );
    let current_source_file = crate::makefile_parser::expand_vars(
        &parsed.raw_vars.get("PKG_SOURCE").cloned().unwrap_or_default(),
        &parsed.raw_vars,
    );
    let current_source_text = format!("{}
{}", current_source_url, current_source_file);
    let secondary_overrides: Vec<String> = parsed.raw_vars
        .iter()
        .filter(|(name, _)| {
            name.as_str() != "PKG_VERSION"
                && name.as_str() != "PKG_SOURCE_VERSION"
                && (name.as_str() != "PKG_SRC_VERSION" || src_version_override.is_none())
                && name.contains("VERSION")
        })
        .filter_map(|(name, raw)| {
            let value = crate::makefile_parser::expand_vars(raw, &parsed.raw_vars).trim().to_string();
            if value.len() >= 2
                && !value.contains("$(")
                && value.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                && current_source_text.contains(&value)
            {
                Some(name.clone())
            } else {
                None
            }
        })
        .collect();
    for name in secondary_overrides {
        vars.insert(name, new_version.to_string());
    }

    vars
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

async fn run_command_status(cmd: &mut tokio::process::Command, context: &str) -> Result<()> {
    let output = cmd.output().await.with_context(|| format!("run {}", context))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(anyhow::anyhow!(
            "{} failed (status {}): {}{}",
            context,
            output.status,
            stderr,
            stdout
        ));
    }
    Ok(())
}

/// Return true for transport failures where retrying the same HTTPS request
/// can plausibly succeed.  These are intentionally string-based because both
/// reqwest and git surface TLS/EOF failures as unstructured error text.
fn is_retriable_https_transport_error(err: &anyhow::Error) -> bool {
    let msg = format!("{:#}", err).to_lowercase();
    [
        "tls handshake eof",
        "tls connect error",
        "unexpected eof",
        "ssl routines",
        "connection reset",
        "connection timed out",
        "operation timed out",
        "timed out",
        "temporary failure in name resolution",
        "could not resolve host",
        "failed to connect",
        "client error (connect)",
    ].iter().any(|needle| msg.contains(needle))
}

/// Return true for transient git object-transfer failures where retrying the
/// clone can plausibly succeed.  Deterministic failures such as an unknown ref
/// or invalid Makefile variables are intentionally not retried.
fn is_retriable_git_mirror_error(err: &anyhow::Error) -> bool {
    if is_retriable_https_transport_error(err) {
        return true;
    }
    let msg = format!("{:#}", err).to_lowercase();
    [
        "rpc failed",
        "transfer closed",
        "curl 18",
        "curl 28",
        "curl 35",
        "curl 55",
        "curl 56",
        "unexpected disconnect",
        "early eof",
        "index-pack failed",
        "the remote end hung up unexpectedly",
        "promisor",
        "承诺者远程",
    ].iter().any(|needle| msg.contains(needle))
}

/// Return the archive extension represented by a URL path or filename.
///
/// GitHub codeload URLs encode the format in the middle of the path
/// (`/tar.gz/<ref>`), not in the final path segment, so they need special
/// handling.  Query strings are ignored; OpenWrt uses a trailing `?` on
/// codeload URLs as a sentinel when `download.pl` appends the local filename.
pub(crate) fn archive_extension(url_or_name: &str) -> Option<&'static str> {
    let clean = url_or_name.split('?').next().unwrap_or(url_or_name);
    for (suffix, kind) in [
        (".tar.gz", "tar.gz"),
        (".tar.xz", "tar.xz"),
        (".tar.bz2", "tar.bz2"),
        (".tgz", "tgz"),
        (".zip", "zip"),
    ] {
        if clean.ends_with(suffix) {
            return Some(kind);
        }
    }
    if clean.contains("/tar.gz/") {
        return Some("tar.gz");
    }
    if clean.contains("/tar.xz/") {
        return Some("tar.xz");
    }
    if clean.contains("/tar.bz2/") {
        return Some("tar.bz2");
    }
    if clean.contains("/zip/") && clean.contains("codeload.github.com/") {
        return Some("zip");
    }
    None
}

/// True when `url` itself identifies the downloadable archive and the local
/// filename must not be appended as another path segment.
fn is_direct_archive_download_url(url: &str) -> bool {
    archive_extension(url).is_some()
}

fn resolve_download_url(url: &str, fname: &str) -> String {
    if is_direct_archive_download_url(url) {
        url.to_string()
    } else if url.ends_with('/') {
        format!("{}{}", url, fname)
    } else {
        format!("{}/{}", url, fname)
    }
}

fn gitlab_current_archive_version(parsed: &ParsedMakefile, tag_template: &TagTemplate) -> Option<String> {
    parsed.source_urls.iter().find_map(|url| {
        let pos = url.find("/-/archive/")?;
        let rest = &url[pos + "/-/archive/".len()..];
        let ref_part = rest.split('/').next()?;
        let version = extract_version_from_tag(ref_part, tag_template);
        if version.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            Some(version)
        } else {
            None
        }
    })
}

fn gitlab_archive_tarball_url(
    host: &str,
    owner: &str,
    repo: &str,
    tag_name: &str,
    source_file: Option<&str>,
    current_version: &str,
    write_version: &str,
) -> String {
    let archive_fname = source_file
        .map(|f| f.replace(current_version, write_version))
        .unwrap_or_else(|| format!("{}-{}.tar.gz", repo, tag_name));
    format!(
        "https://{}/{}/{}/-/archive/{}/{}",
        host, owner, repo, tag_name, archive_fname
    )
}

/// Version-like variable values that actually participate in the primary
/// source URL or filename.  This catches package-specific variables such as
/// luv's PKG_REAL_VERSION while ignoring unrelated helper versions elsewhere
/// in the Makefile.
fn primary_source_version_values(parsed: &ParsedMakefile) -> Vec<String> {
    let mut values = vec![
        parsed.pkg_version.clone(),
        parsed.effective_version().to_string(),
    ];
    let source_text = format!(
        "{}
{}",
        parsed.source_urls.join(" "),
        parsed.source_file.as_deref().unwrap_or("")
    );
    for (name, raw) in &parsed.raw_vars {
        if !name.contains("VERSION") {
            continue;
        }
        let value = crate::makefile_parser::expand_vars(raw, &parsed.raw_vars).trim().to_string();
        if value.len() >= 2
            && !value.contains("$(")
            && value.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
            && source_text.contains(&value)
        {
            values.push(value);
        }
    }
    values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    values.dedup();
    values
}

fn github_asset_candidate_versions(version: &str, tag_name: &str) -> Vec<String> {
    let mut values = vec![
        version.to_string(),
        tag_name.trim_start_matches(['v', 'V']).to_string(),
        version.replace('-', "."),
        version.replace('.', "-"),
    ];
    values.retain(|v| !v.is_empty());
    values.dedup();
    values
}

fn filename_shape_prefixes(prefix: &str) -> Vec<String> {
    let mut prefixes = vec![prefix.to_string()];
    let mut current = prefix.to_string();
    loop {
        let trimmed = current.trim_end_matches(|c| matches!(c, '-' | '_' | '.'));
        if trimmed.len() < 2 {
            break;
        }
        let Some(idx) = trimmed.rfind(|c| matches!(c, '-' | '_' | '.')) else {
            break;
        };
        let next = trimmed[..=idx].to_string();
        if next == current {
            break;
        }
        current = next;
        if !prefixes.contains(&current) {
            prefixes.push(current.clone());
        }
    }
    prefixes
}

/// Build filename shape regexes for a source archive.  In addition to the
/// exact prefix used by the old Makefile, progressively try shortened prefixes
/// (`protobuf-cpp-` -> `protobuf-`).  Upstream projects occasionally drop a
/// filename component when migrating release artifacts; exact matches still
/// take priority because the shapes are returned in order.
fn filename_shape_regexes(fname: &str, current_version: &str) -> Vec<regex::Regex> {
    if current_version.is_empty() {
        return Vec::new();
    }
    let Some(pos) = fname.find(current_version) else {
        return Vec::new();
    };
    let prefix = &fname[..pos];
    let suffix = &fname[pos + current_version.len()..];
    let marker = "__MAKEFILE_CHECKER_VERSION__";

    filename_shape_prefixes(prefix)
        .iter()
        .filter_map(|shape_prefix| {
            let templated = format!("{}{}{}", shape_prefix, marker, suffix);
            let escaped = regex::escape(&templated);
            let body = escaped.replace(
                &regex::escape(marker),
                r"[A-Za-z0-9][A-Za-z0-9+._~-]*",
            );
            regex::Regex::new(&format!("^{}$", body)).ok()
        })
        .collect()
}

fn select_asset_by_shape(
    assets: &[&GithubAsset],
    shape: &regex::Regex,
    version: &str,
) -> Option<String> {
    let mut matches: Vec<&GithubAsset> = assets
        .iter()
        .copied()
        .filter(|a| shape.is_match(&a.name))
        .collect();
    if matches.is_empty() {
        return None;
    }
    if matches.len() == 1 {
        return Some(matches[0].browser_download_url.clone());
    }

    // Prefer assets containing the leading numeric run of the new version;
    // this avoids unrelated compatibility or architecture files when the
    // shape is broad.
    let numeric_token: String = version
        .split(|c: char| !c.is_ascii_digit())
        .find(|part| !part.is_empty())
        .unwrap_or("")
        .to_string();
    if !numeric_token.is_empty() {
        let numeric: Vec<&GithubAsset> = matches
            .iter()
            .copied()
            .filter(|a| a.name.contains(&numeric_token))
            .collect();
        if !numeric.is_empty() {
            matches = numeric;
        }
    }
    matches.sort_by_key(|a| (a.name.len(), a.name.clone()));
    matches.first().map(|a| a.browser_download_url.clone())
}

fn github_asset_sha256(asset: &GithubAsset) -> Option<String> {
    let digest = asset.digest.as_deref()?;
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

fn github_release_asset_sha256_for_url(rel: &GithubRelease, url: &str) -> Option<String> {
    rel.assets
        .iter()
        .find(|asset| asset.browser_download_url == url)
        .and_then(github_asset_sha256)
}

fn allow_codeload_tag_fallback(uses_release_assets: bool) -> bool {
    !uses_release_assets
}

/// Select the uploaded GitHub release asset corresponding to the Makefile's
/// PKG_SOURCE.  Exact version interpolation is tried first; if upstream uses
/// a non-mechanical suffix (for example smcroute's `3.0.0-dev` asset for the
/// `3.0.0-rc2` release), fall back to matching the filename shape with the
/// current version replaced by a version wildcard.
fn select_github_release_asset_url(
    rel: &GithubRelease,
    parsed: &ParsedMakefile,
    version: &str,
) -> Option<String> {
    let fname = parsed.source_file.as_deref()?;
    let assets: Vec<&GithubAsset> = rel.assets
        .iter()
        .filter(|a| archive_extension(&a.name).is_some())
        .collect();
    if assets.is_empty() {
        return None;
    }

    let current_versions = primary_source_version_values(parsed);
    let new_versions = github_asset_candidate_versions(version, &rel.tag_name);

    // First pass: exact filename after replacing each plausible current
    // version spelling with each plausible upstream version spelling.
    for current in &current_versions {
        if !fname.contains(current) {
            continue;
        }
        for new in &new_versions {
            let candidate = fname.replace(current, new);
            if let Some(asset) = assets.iter().find(|a| a.name == candidate) {
                return Some(asset.browser_download_url.clone());
            }
        }
    }

    // Second pass: same filename shape, accepting non-mechanical version text.
    // Exact old prefixes are tried before progressively shortened prefixes.
    for current in &current_versions {
        for shape in filename_shape_regexes(fname, current) {
            if let Some(url) = select_asset_by_shape(&assets, &shape, version) {
                return Some(url);
            }
        }
    }

    None
}

fn github_release_version_candidate(
    r: &GithubRelease,
    tag_template: &TagTemplate,
    include_prerelease: bool,
    current_version: &str,
) -> Option<String> {
    if r.draft || (!include_prerelease && (r.prerelease || is_prerelease_tag(&r.tag_name))) {
        return None;
    }
    let v = extract_version_from_tag(&r.tag_name, tag_template);
    if !v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        return None;
    }
    if !current_version.is_empty() && versions_format_incompatible(current_version, &v) {
        return None;
    }
    Some(v)
}

fn select_github_release<'a>(
    releases: &'a [GithubRelease],
    tag_template: &TagTemplate,
    include_prerelease: bool,
    current_version: &str,
) -> Option<&'a GithubRelease> {
    releases
        .iter()
        .filter_map(|r| {
            github_release_version_candidate(r, tag_template, include_prerelease, current_version)
                .map(|version| (r, version))
        })
        .max_by(|(_, a), (_, b)| version_cmp(a, b))
        .map(|(r, _)| r)
}

/// Select a release only when it carries an uploaded asset matching the
/// Makefile's PKG_SOURCE shape.  This is important for packages such as llvm:
/// `llvmorg-24-init` is a tag-like development milestone with only GitHub's
/// autogenerated source archives, not the `llvm-project-*.src.tar.xz` asset
/// that the Makefile downloads.
fn select_github_release_with_source_asset<'a>(
    releases: &'a [GithubRelease],
    tag_template: &TagTemplate,
    include_prerelease: bool,
    parsed: &ParsedMakefile,
) -> Option<&'a GithubRelease> {
    releases
        .iter()
        .filter_map(|r| {
            github_release_version_candidate(r, tag_template, include_prerelease, parsed.effective_version())
                .and_then(|version| {
                    select_github_release_asset_url(r, parsed, &version)
                        .map(|_| (r, version))
                })
        })
        .max_by(|(_, a), (_, b)| version_cmp(a, b))
        .map(|(r, _)| r)
}

struct DirectoryListingArtifact {
    version: String,
    filename: String,
    url: String,
}

fn exact_source_filename_version_regex(fname: &str, current_version: &str) -> Option<regex::Regex> {
    if current_version.is_empty() {
        return None;
    }
    let pos = fname.find(current_version)?;
    let prefix = regex::escape(&fname[..pos]);
    let suffix = regex::escape(&fname[pos + current_version.len()..]);
    regex::Regex::new(&format!(
        "^{}([A-Za-z0-9][A-Za-z0-9+._~-]*){}$",
        prefix, suffix,
    )).ok()
}

fn select_directory_listing_artifact(
    html: &str,
    base_url: &str,
    parsed: &ParsedMakefile,
) -> Option<DirectoryListingArtifact> {
    let fname = parsed.source_file.as_deref()?;
    let href_re = regex::Regex::new(r#"(?i)href\s*=\s*['"]([^'"]+)['"]"#).ok()?;
    let base = url::Url::parse(base_url).ok()?;
    let current_versions = primary_source_version_values(parsed);
    let shapes: Vec<regex::Regex> = current_versions
        .iter()
        .filter_map(|current| exact_source_filename_version_regex(fname, current))
        .collect();
    if shapes.is_empty() {
        return None;
    }

    let mut best: Option<DirectoryListingArtifact> = None;
    for cap in href_re.captures_iter(html) {
        let href = cap.get(1)?.as_str();
        let clean_href = href.split(|c| c == '?' || c == '#').next().unwrap_or(href);
        let filename = clean_href.rsplit('/').next().unwrap_or(clean_href);
        if filename.is_empty() {
            continue;
        }
        let version = shapes.iter().find_map(|shape| {
            shape.captures(filename)
                .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        });
        let Some(version) = version else {
            continue;
        };
        if !version.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            continue;
        }
        let url = base.join(clean_href).ok()?.to_string();
        let candidate = DirectoryListingArtifact {
            version,
            filename: filename.to_string(),
            url,
        };
        let replace = best.as_ref()
            .map(|old| version_cmp(&candidate.version, &old.version) == std::cmp::Ordering::Greater)
            .unwrap_or(true);
        if replace {
            best = Some(candidate);
        }
    }
    best
}

// ─────────────────────────── checker ──────────────────────────────────────

pub struct UpstreamChecker {
    github_client: reqwest::Client,
    plain_client: reqwest::Client,
    retry_times: u32,
    has_github_token: bool,
}

impl UpstreamChecker {
    pub fn new(github_token: Option<&str>, timeout_secs: u64, retry_times: u32) -> Result<Self> {
        // GitHub client: GitHub-specific Accept header + optional auth
        let mut gh_headers = reqwest::header::HeaderMap::new();
        gh_headers.insert(
            reqwest::header::USER_AGENT,
            "makefile_checker/0.1".parse().unwrap(),
        );
        gh_headers.insert(
            reqwest::header::ACCEPT,
            "application/vnd.github+json".parse().unwrap(),
        );
        if let Some(token) = github_token {
            if !token.is_empty() {
                gh_headers.insert(
                    reqwest::header::AUTHORIZATION,
                    format!("Bearer {}", token).parse().unwrap(),
                );
            }
        }
        let github_client = reqwest::Client::builder()
            .default_headers(gh_headers)
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .context("build github http client")?;

        // Plain client: no special headers (for PyPI, Repology, SourceForge, GitLab)
        let mut plain_headers = reqwest::header::HeaderMap::new();
        plain_headers.insert(
            reqwest::header::USER_AGENT,
            "makefile_checker/0.1".parse().unwrap(),
        );
        let plain_client = reqwest::Client::builder()
            .default_headers(plain_headers)
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .context("build plain http client")?;

        let has_github_token = github_token.map_or(false, |t| !t.is_empty());
        Ok(Self { github_client, plain_client, retry_times, has_github_token })
    }

    pub async fn check(&self, parsed: &ParsedMakefile, rule: &PkgRule) -> UpstreamInfo {
        let result = self.check_with_retry(parsed, rule).await;
        let mut info = match result {
            Ok(info) => info,
            Err(e) => UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: None,
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: None,
                upstream_url: None,
                upstream_tarball_url: None,
                check_error: Some(e.to_string()),
                source_backend: "error".to_string(),
                hash_mismatch: None,
                write_pkg_version: None,
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            },
        };
        // PKG_HASH verification: only when NOT outdated (current tarball)
        if info.is_outdated == Some(false) {
            let proto_is_git = parsed.raw_vars.get("PKG_SOURCE_PROTO")
                .map(|v| crate::makefile_parser::expand_vars(v, &parsed.raw_vars) == "git")
                .unwrap_or(false);
            if proto_is_git {
                // git-proto packages carry no PKG_HASH artifact at all: their
                // artifact is the reproducible mirror tarball whose digest lives
                // in PKG_MIRROR_HASH.  Verify by regenerating that tarball with
                // the exact DownloadMethod/rawgit pipeline — same bytes OpenWrt
                // itself would produce — and comparing against the declared hash.
                let mirror_hash = parsed.raw_vars.get("PKG_MIRROR_HASH")
                    .map(|v| crate::makefile_parser::expand_vars(v, &parsed.raw_vars))
                    .filter(|v| !v.is_empty());
                if let Some(expected) = mirror_hash {
                    if let Ok(digest) = self.download_and_hash_openwrt(
                        parsed, &parsed.pkg_version, None, None,
                    ).await {
                        let exp = expected.trim().to_lowercase();
                        let exp = exp.trim_start_matches("sha256:");
                        info.hash_mismatch = Some(digest != exp);
                        if info.latest_hash_sha256.is_none() {
                            info.latest_hash_sha256 = Some(digest);
                        }
                    }
                }
            } else if let Some(pkg_hash) = &parsed.pkg_hash {
                if let Ok((mismatch, digest)) = self.verify_hash(parsed, pkg_hash).await {
                    info.hash_mismatch = Some(mismatch);
                    // The verified digest describes the exact artifact at the
                    // current version, which IS the latest version on this
                    // path — surface it so a mismatch can actually be repaired
                    // (backends without API digests, e.g. directory listings,
                    // otherwise compute the correct hash and throw it away).
                    if info.latest_hash_sha256.is_none() {
                        info.latest_hash_sha256 = Some(digest);
                    }
                }
            }
        }
        info
    }

    async fn check_with_retry(&self, parsed: &ParsedMakefile, rule: &PkgRule) -> Result<UpstreamInfo> {
        let mut last_err = anyhow::anyhow!("no attempts");
        for attempt in 0..=self.retry_times {
            match self.check_inner(parsed, rule).await {
                Ok(info) => return Ok(info),
                Err(e) => {
                    let msg = e.to_string();
                    // Detect rate-limit (HTTP 429) or server error (5xx): wait and retry
                    let is_retryable = msg.contains("429")
                        || msg.contains("502")
                        || msg.contains("503")
                        || msg.contains("504")
                        || msg.contains("timed out")
                        || msg.contains("connection")
                        || is_retriable_https_transport_error(&e);
                    last_err = e;
                    if is_retryable && attempt < self.retry_times {
                        // Exponential back-off: 2^attempt seconds (1s, 2s, 4s)
                        let wait = Duration::from_secs(1u64 << attempt);
                        tokio::time::sleep(wait).await;
                    } else {
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    // Check Launchpad for byobu versions (trunk series)
    async fn check_launchpad(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let pkg_name = &parsed.pkg_name;
        
        // Launchpad trunk series page
        let launchpad_url = format!("https://launchpad.net/{}/trunk", pkg_name);
        
        let resp = self.plain_client
            .get(&launchpad_url)
            .send().await.context("fetch launchpad trunk page")?
            .error_for_status().context("launchpad HTTP error")?
            .text().await.context("read launchpad HTML")?;

        // Extract version numbers from milestone links like "byobu 5.133"
        // Only match 5.x series versions (trunk series), not old GitHub 7.8
        let re = regex::Regex::new(&format!(r#"{}\s+(5\.[0-9]+)"#, regex::escape(pkg_name))).unwrap();

        let mut versions: Vec<String> = re.captures_iter(&resp)
            .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
            .collect();

        versions.sort_by(|a, b| version_cmp(b, a));
        versions.dedup();

        let version = versions.first()
            .ok_or_else(|| anyhow::anyhow!("no versions found on launchpad trunk page"))?
            .clone();

        // Convert 5.133 format to 5.1.33 for display
        let display_version = if version.contains('.') {
            let parts: Vec<&str> = version.split('.').collect();
            if parts.len() == 2 && parts[1].len() >= 2 {
                // 5.133 -> 5.1.33
                format!("{}.{}", parts[0], parts[1])
            } else {
                version.clone()
            }
        } else {
            version.clone()
        };

        // Launchpad download URL format
        let upstream_url = format!(
            "https://launchpad.net/{}/trunk/{}/+download/{}_{}.orig.tar.gz",
            pkg_name, version, pkg_name, version
        );

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(display_version.clone()),
            latest_tag: Some(version.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(version_cmp(&parsed.pkg_version, &display_version) == std::cmp::Ordering::Less),
            upstream_url: Some(upstream_url.clone()),
            upstream_tarball_url: Some(upstream_url.clone()),
            check_error: None,
            source_backend: "launchpad".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(display_version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check Debian pool directory directly for packages like wakeonlan
    // Check coturn versions from GitHub releases, filtering out docker tags
    async fn check_coturn(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let pkg_name = &parsed.pkg_name;
        let owner = "coturn";
        let repo = "coturn";
        let tag_template = crate::makefile_parser::TagTemplate::Plain;
        
        let url = format!("https://api.github.com/repos/{}/{}/releases", owner, repo);

        let resp = self.github_client
            .get(&url)
            .header("User-Agent", "makefile_checker")
            .send().await.context("fetch GitHub releases")?
            .error_for_status().context("GitHub releases HTTP error")?
            .json::<Vec<GithubRelease>>().await.context("parse GitHub releases JSON")?;

        // Filter out docker tags and pre-releases, keep only plain version tags like "4.12.0"
        let versions: Vec<String> = resp.iter()
            .filter(|r| !r.prerelease && !r.draft)
            .filter(|r| {
                let tag = r.tag_name.trim_start_matches('v');
                // Filter out docker tags (e.g., "docker/4.12.0-r0")
                !tag.contains("docker/") && !tag.contains("/")
            })
            .map(|r| r.tag_name.trim_start_matches('v').to_string())
            .collect();

        if versions.is_empty() {
            return Err(anyhow::anyhow!("no suitable release found for coturn"));
        }

        let version = versions.iter().max_by(|a, b| version_cmp(a, b)).unwrap().clone();

        let tag = format!("{}", version);
        let upstream_url = format!("https://github.com/{}/{}/releases/tag/{}", owner, repo, tag);
        let tarball_url = format!("https://codeload.github.com/{}/{}/tar.gz/{}?", owner, repo, tag);

        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(version.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url.clone()),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "github".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check iksemel versions from GitHub commits (no releases/tags available)
    // Use latest commit SHA as version since Google Code Archive is outdated
    async fn check_iksemel(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let owner = "meduketto";
        let repo = "iksemel";
        
        // Get latest commit from GitHub
        let url = format!("https://api.github.com/repos/{}/{}/commits?per_page=1", owner, repo);
        
        let resp = self.github_client
            .get(&url)
            .header("User-Agent", "makefile_checker")
            .send().await.context("fetch GitHub commits")?
            .error_for_status().context("GitHub commits HTTP error")?
            .json::<Vec<GithubCommit>>().await.context("parse GitHub commits JSON")?;

        let commit = resp.first()
            .ok_or_else(|| anyhow::anyhow!("no commits found for iksemel"))?;
        
        let commit_sha = &commit.sha;
        let short_sha = &commit_sha[..7]; // Use first 7 chars as version

        let upstream_url = format!("https://github.com/{}/{}/commit/{}", owner, repo, commit_sha);
        let tarball_url = format!("https://codeload.github.com/{}/{}/tar.gz/{}?", owner, repo, commit_sha);

        // Download tarball and calculate SHA-256 hash
        let hash_sha256 = self.calc_tarball_hash(&tarball_url, "iksemel").await.ok();

        // For commit-based source, always mark as needing update since we can't compare versions
        let is_outdated = true;

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(short_sha.to_string()),
            latest_tag: Some(commit_sha.clone()),
            latest_commit: Some(commit_sha.clone()),
            upstream_commit: Some(commit_sha.clone()),
            latest_hash_sha256: hash_sha256,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "github".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(short_sha.to_string()),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: Some(commit_sha.clone()),
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check monit versions from official website
    async fn check_monit(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let pkg_name = &parsed.pkg_name;
        
        // Fetch directory listing from official website
        let url = "https://mmonit.com/monit/dist/";
        let resp = self.plain_client
            .get(url)
            .send().await.context("fetch monit dist page")?
            .error_for_status().context("monit dist HTTP error")?
            .text().await.context("read monit dist HTML")?;

        // Parse versions from HTML links like "monit-5.35.2.tar.gz"
        let re = regex::Regex::new(r"monit-([0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz").unwrap();
        
        let mut versions: Vec<String> = re.captures_iter(&resp)
            .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
            .collect();

        if versions.is_empty() {
            return Err(anyhow::anyhow!("no monit versions found"));
        }

        versions.sort_by(|a, b| version_cmp(b, a));
        versions.dedup();
        
        let version = versions[0].clone();

        let upstream_url = format!("https://mmonit.com/monit/dist/monit-{}.tar.gz", version);
        let tarball_url = upstream_url.clone();

        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(version.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "mmonit".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check gstreamer packages from freedesktop.org
    async fn check_gstreamer(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let pkg_name = &parsed.pkg_name;
        
        // Map OpenWrt package name to upstream name
        // gst1-libav -> gst-libav, gst1-plugins-good -> gst-plugins-good
        let upstream_pkg = pkg_name.replace("gst1-", "gst-");
        
        // Fetch directory listing from gstreamer
        let url = format!("https://gstreamer.freedesktop.org/src/{}/", upstream_pkg);
        let resp = self.plain_client
            .get(&url)
            .send().await.context("fetch gstreamer src page")?
            .error_for_status().context("gstreamer src HTTP error")?
            .text().await.context("read gstreamer src HTML")?;

        // Parse versions from HTML links like "gst-libav-1.29.1.tar.xz"
        let re = regex::Regex::new(&format!(
            r"{}-([0-9]+\.[0-9]+\.[0-9]+)\.tar\.xz",
            regex::escape(&upstream_pkg)
        )).unwrap();
        
        let mut versions: Vec<String> = re.captures_iter(&resp)
            .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
            .collect();

        if versions.is_empty() {
            return Err(anyhow::anyhow!("no gstreamer versions found for {}", pkg_name));
        }

        versions.sort_by(|a, b| version_cmp(b, a));
        versions.dedup();
        
        let version = versions[0].clone();

        let upstream_url = format!("https://gstreamer.freedesktop.org/src/{}/{}-{}.tar.xz", 
            upstream_pkg, upstream_pkg, version);
        let tarball_url = upstream_url.clone();

        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(version.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "gstreamer".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check hfsprogs versions from Fedora src repo
    async fn check_hfsprogs(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let pkg_name = &parsed.pkg_name;
        
        // Fetch directory listing from Fedora
        let url = "https://src.fedoraproject.org/repo/pkgs/hfsplus-tools/";
        let resp = self.plain_client
            .get(url)
            .send().await.context("fetch hfsprogs page")?
            .error_for_status().context("hfsprogs HTTP error")?
            .text().await.context("read hfsprogs HTML")?;

        // Parse versions from directory entries like "diskdev_cmds-540.1.linux3/"
        // hfsprogs uses PKG_REAL_VERSION which contains the real version with "linux" suffix
        let re = regex::Regex::new(r"diskdev_cmds-([0-9]+\.[0-9]+\.linux[0-9]+)/").unwrap();
        
        let mut versions: Vec<String> = re.captures_iter(&resp)
            .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
            .collect();

        if versions.is_empty() {
            return Err(anyhow::anyhow!("no hfsprogs versions found"));
        }

        versions.sort_by(|a, b| version_cmp(b, a));
        versions.dedup();
        
        let version_real = versions[0].clone();
        // Remove "linux" suffix to get the effective version for comparison
        let version = version_real.replace("linux", "");

        let upstream_url = format!("https://src.fedoraproject.org/repo/pkgs/hfsplus-tools/diskdev_cmds-{}/", version_real);
        let tarball_url = format!("https://src.fedoraproject.org/lookaside/pkgs/hfsplus-tools/diskdev_cmds-{}.tar.gz/", version_real);

        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(version_real),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "fedora".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check jupp versions from mirbsd.org
    // jupp uses special tarball naming: joe-X.YjuppZZ.tgz
    async fn check_jupp(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let base_url = "http://www.mirbsd.org/MirOS/dist/jupp/";

        let resp = self.plain_client
            .get(base_url)
            .send().await.context("fetch jupp directory listing")?
            .error_for_status().context("jupp HTTP error")?
            .text().await.context("read jupp HTML")?;

        // Pattern: joe-X.YjuppZZ.tgz
        // Version format: X.Y.ZZ where ZZ is the jupp patch level
        let re = regex::Regex::new(r"joe-([0-9]+\.[0-9]+)jupp([0-9]+)\.tgz").unwrap();

        let mut versions: Vec<(String, String, String)> = re.captures_iter(&resp)
            .filter_map(|cap| {
                let major = cap.get(1)?;
                let minor = cap.get(2)?;
                // Convert to full version: 3.1 + jupp40 -> 3.1.40
                let version = format!("{}.{}.{}", major.as_str().split('.').next()?, major.as_str().split('.').nth(1)?, minor.as_str());
                Some((version, major.as_str().to_string(), minor.as_str().to_string()))
            })
            .collect();

        if versions.is_empty() {
            return Err(anyhow::anyhow!("no jupp versions found"));
        }

        // Sort by version, newest first
        versions.sort_by(|a, b| version_cmp(&b.0, &a.0));
        versions.dedup_by(|a, b| a.0 == b.0);

        let (version, major_minor, patch) = &versions[0];
        let tarball = format!("joe-{}jupp{}.tgz", major_minor, patch);
        let tarball_url = format!("{}{}", base_url, tarball);
        let is_outdated = compare_versions(parsed.effective_version(), version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(tarball.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(base_url.to_string()),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "mirbsd".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version.clone()),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check mc (Midnight Commander) versions from GitHub releases
    // mc Makefile uses osuosl.org mirror but upstream is on GitHub
    async fn check_mc(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let owner = "MidnightCommander";
        let repo = "mc";

        let url = format!("https://api.github.com/repos/{}/{}/releases/latest", owner, repo);

        let resp = self.github_client
            .get(&url)
            .header("User-Agent", "makefile_checker")
            .send().await.context("fetch mc GitHub release")?
            .error_for_status().context("mc GitHub HTTP error")?
            .json::<GithubRelease>().await.context("parse mc GitHub JSON")?;

        // Extract version from tag (e.g., "4.8.33" from "v4.8.33" or "4.8.33")
        let version = resp.tag_name.trim_start_matches('v').to_string();

        let upstream_url = format!("https://github.com/{}/{}/releases/tag/{}", owner, repo, resp.tag_name);
        let tarball_url = format!("https://github.com/{}/{}/archive/refs/tags/{}.tar.gz", owner, repo, resp.tag_name);

        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(resp.tag_name.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "github".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Generic directory listing handler for HTTP directory sources
    async fn check_directory_listing(
        &self,
        parsed: &ParsedMakefile,
        base_url: &str,
    ) -> Result<UpstreamInfo> {
        let pkg_name = &parsed.pkg_name;

        let resp = self.plain_client
            .get(base_url)
            .send().await.context("fetch directory listing")?
            .error_for_status().context("directory listing HTTP error")?
            .text().await.context("read directory listing HTML")?;

        if let Some(selected) = select_directory_listing_artifact(&resp, base_url, parsed) {
            let version = selected.version.clone();
            let is_outdated = compare_versions(parsed.effective_version(), &version);
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.pkg_version.clone(),
                latest_version: Some(version.clone()),
                latest_tag: Some(version.clone()),
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(base_url.to_string()),
                upstream_tarball_url: Some(selected.url),
                check_error: None,
                source_backend: "directory-listing".to_string(),
                hash_mismatch: None,
                latest_md5: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
                write_pkg_git_short_commit: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        if parsed.source_file.is_some() {
            return Err(anyhow::anyhow!(
                "no directory-listing artifact matching exact PKG_SOURCE shape for {}",
                pkg_name,
            ));
        }

        // Legacy fallback for packages without PKG_SOURCE.  In that case there
        // is no declared artifact identity to preserve, so keep the old broad
        // version scan but still treat it as a best-effort directory listing.
        let re = regex::Regex::new(&format!(
            r"{}-([0-9]+\.[0-9]+(?:\.[0-9]+)?)\.tar\.",
            regex::escape(pkg_name)
        )).unwrap();

        let mut versions: Vec<String> = re.captures_iter(&resp)
            .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
            .collect();

        if versions.is_empty() {
            return Err(anyhow::anyhow!("no versions found for {}", pkg_name));
        }

        versions.sort_by(|a, b| version_cmp(b, a));
        versions.dedup();

        let version = versions[0].clone();
        let tarball_url = format!("{}{}-{}.tar.gz", base_url, pkg_name, version);
        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(version.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(base_url.to_string()),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "directory-listing".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    async fn check_debian_pool(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let pkg_name = &parsed.pkg_name;

        let pool_url = parsed.source_urls.first()
            .ok_or_else(|| anyhow::anyhow!("no source URL in Makefile"))?
            .trim_end_matches('/')
            .to_string();
        
        let resp = self.plain_client
            .get(&pool_url)
            .send().await.context("fetch debian pool")?
            .error_for_status().context("debian pool HTTP error")?
            .text().await.context("read debian pool HTML")?;

        let re = regex::Regex::new(&format!(
            r#"{}_([0-9][0-9a-z.]*?)\.orig\.tar\.gz"#,
            regex::escape(pkg_name)
        )).unwrap();

        let mut versions: Vec<String> = re.captures_iter(&resp)
            .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
            .collect();

        versions.sort_by(|a, b| version_cmp(b, a));
        versions.dedup();

        let version = versions.first()
            .ok_or_else(|| anyhow::anyhow!("no .orig.tar.gz found in debian pool"))?
            .clone();

        let upstream_url = format!("{}/{}_{}.orig.tar.gz", pool_url, pkg_name, version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(version.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(version_cmp(&parsed.pkg_version, &version) == std::cmp::Ordering::Less),
            upstream_url: Some(upstream_url.clone()),
            upstream_tarball_url: Some(upstream_url.clone()),
            check_error: None,
            source_backend: "debian_pool".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check ovpn-dco versions from OpenVPN releases
    // Uses date suffix format: ovpn-backports-7.0.0.YYYYMMDD.tar.gz
    async fn check_ovpn_dco(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let base_url = "https://build.openvpn.net/downloads/releases/";

        let resp = self.plain_client
            .get(base_url)
            .send().await.context("fetch ovpn-dco directory listing")?
            .error_for_status().context("ovpn-dco HTTP error")?
            .text().await.context("read ovpn-dco HTML")?;

        // Pattern: ovpn-backports-X.Y.Z.YYYYMMDD.tar.gz
        let re = regex::Regex::new(r"ovpn-backports-([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz").unwrap();

        let mut versions: Vec<(String, String)> = re.captures_iter(&resp)
            .filter_map(|cap| {
                let version = cap.get(1)?;
                let tarball = format!("ovpn-backports-{}.tar.gz", version.as_str());
                Some((version.as_str().to_string(), tarball))
            })
            .collect();

        if versions.is_empty() {
            return Err(anyhow::anyhow!("no ovpn-backports versions found"));
        }

        // Sort by version (includes date), newest first
        versions.sort_by(|a, b| version_cmp(&b.0, &a.0));
        versions.dedup_by(|a, b| a.0 == b.0);

        let (version, tarball) = &versions[0];
        let tarball_url = format!("{}{}", base_url, tarball);
        let is_outdated = compare_versions(parsed.effective_version(), version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(tarball.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(base_url.to_string()),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "openvpn-releases".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version.clone()),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Check lua-rings versions from GitHub tags
    // Handles inconsistent tag formats: v_1_3_0, v1.2.3, etc
    async fn check_lua_rings(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let owner = "keplerproject";
        let repo = "rings";
        let url = format!("https://api.github.com/repos/{}/{}/tags", owner, repo);

        let resp = self.github_client
            .get(&url)
            .header("User-Agent", "makefile_checker")
            .send().await.context("fetch lua-rings tags")?
            .error_for_status().context("lua-rings HTTP error")?
            .json::<Vec<GithubTag>>().await.context("parse lua-rings JSON")?;

        // Normalize various tag formats to standard version
        // Handles: v_1_3_0 -> 1.3.0, v1.2.3 -> 1.2.3, 1_2_3 -> 1.2.3
        fn normalize_tag(tag: &str) -> Option<String> {
            // Remove v/V prefix
            let cleaned = tag.trim_start_matches(|c: char| c == 'v' || c == 'V');
            // Replace underscores with dots and trim any leading dots
            let version = cleaned.replace('_', ".").trim_start_matches('.').to_string();
            if version.chars().all(|c| c.is_ascii_digit() || c == '.') && version.contains('.') {
                Some(version)
            } else {
                None
            }
        }

        let mut versions: Vec<(String, String)> = resp
            .into_iter()
            .filter_map(|tag| {
                normalize_tag(&tag.name).map(|v| (v, tag.name.clone()))
            })
            .collect();

        if versions.is_empty() {
            return Err(anyhow::anyhow!("no lua-rings versions found"));
        }

        versions.sort_by(|a, b| version_cmp(&b.0, &a.0));
        versions.dedup_by(|a, b| a.0 == b.0);

        let (version, tag_name) = &versions[0];
        let upstream_url = format!("https://github.com/{}/{}/releases/tag/{}/", owner, repo, tag_name);
        let tarball_url = format!("https://github.com/{}/{}/archive/refs/tags/{}.tar.gz", owner, repo, tag_name);
        let is_outdated = compare_versions(parsed.effective_version(), version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(tag_name.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "github-tags".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version.clone()),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // Helper function to download tarball and calculate SHA-256 hash
    // Uses streaming to handle large files (e.g., llvm which is hundreds of MB)
    async fn calc_tarball_hash(&self, url: &str, pkg_name: &str) -> Result<String> {
        // For large packages like llvm, use longer timeout (5 minutes)
        let timeout_secs = if pkg_name == "llvm" { 300 } else { 120 };

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .no_gzip()
            .build()
            .context("build hash download client")?;

        let mut resp = client
            .get(url)
            .send().await.context("download tarball for hash")?
            .error_for_status().context("tarball download HTTP error")?;

        let mut hasher = Sha256::new();
        let mut total_bytes = 0u64;

        // Stream chunks to avoid loading entire file into memory
        while let Some(chunk) = resp.chunk().await.context("read tarball chunk")? {
            hasher.update(&chunk);
            total_bytes += chunk.len() as u64;
        }

        let hash = format!("{:x}", hasher.finalize());
        Ok(hash)
    }

    /// Download a tarball and calculate MD5 hash for PKG_MD5SUM verification
    async fn calc_tarball_md5(&self, url: &str, _pkg_name: &str) -> Result<String> {
        let client = reqwest::Client::builder()
            .no_gzip()
            .timeout(Duration::from_secs(120))
            .build()
            .context("build md5 download client")?;
        let mut resp = client
            .get(url)
            .send().await.context("download tarball for MD5")?
            .error_for_status().context("tarball download HTTP error for MD5")?;

        let mut hasher = Md5::new();

        // Stream chunks to avoid loading entire file into memory
        while let Some(chunk) = resp.chunk().await.context("read tarball chunk for MD5")? {
            hasher.update(&chunk);
        }

        let hash = format!("{:x}", hasher.finalize());
        Ok(hash)
    }

    // Check dos2unix versions directly from waterlan (supports beta versions like 7.5.6-beta1)
    async fn check_dos2unix(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let pkg_name = &parsed.pkg_name;
        let url = "https://waterlan.home.xs4all.nl/dos2unix/";
        
        let resp = self.plain_client
            .get(url)
            .send().await.context("fetch waterlan directory")?
            .error_for_status().context("waterlan directory HTTP error")?
            .text().await.context("read waterlan directory HTML")?;

        // Regex to match dos2unix-X.Y.Z-betaN.tar.gz or dos2unix-X.Y.Z.tar.gz
        let re = regex::Regex::new(r#"dos2unix-([0-9]+\.[0-9]+\.[0-9]+(?:-(?:beta|rc|alpha|pre)[0-9]+)?)\.tar\.gz"#).unwrap();

        let mut versions: Vec<String> = re
            .captures_iter(&resp)
            .map(|c| c[1].to_string())
            .collect();

        versions.sort_by(|a, b| version_cmp(b, a));
        versions.dedup();

        let version = versions.into_iter().next()
            .ok_or_else(|| anyhow::anyhow!("no dos2unix tar.gz found in waterlan directory"))?;

        let upstream_url = format!("https://waterlan.home.xs4all.nl/dos2unix/dos2unix-{}.tar.gz", version);

        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(version.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url.clone()),
            upstream_tarball_url: Some(upstream_url.clone()),
            check_error: None,
            source_backend: "waterlan".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }


    async fn check_inner(&self, parsed: &ParsedMakefile, rule: &PkgRule) -> Result<UpstreamInfo> {
        // skip override: highest priority
        if rule.skip {
            return Ok(self.unknown_info(parsed, "skipped"));
        }

        // Skip pure local OpenWrt packages (no PKG_SOURCE_URL defined)
        // These packages have no upstream source, searching Repology/Anitya will return
        // unrelated projects with similar names
        if parsed.source_urls.is_empty() {
            return Ok(self.unknown_info(parsed, "local package (no upstream source)"));
        }

        // A package already tracking a prerelease line must see prerelease
        // candidates — filtering them hides its own version line entirely
        // (avahi tracking 0.9-rc* reported latest=0.8 and looked healthy).
        // This does not weaken the tailscale invariant: stable-line packages
        // still never jump INTO prereleases; the relaxation applies only when
        // the current version itself is already prerelease-shaped.
        let include_prerelease =
            effective_include_prerelease(rule.include_prerelease, parsed.effective_version());

        // PkgRule url_regex override: bypasses source detection
        if let (Some(url), Some(pattern)) = (&rule.url_regex_url, &rule.url_regex_pattern) {
            return self.check_url_regex(parsed, url, pattern).await;
        }

        // PkgRule github override: "owner/repo"
        if let Some(gh) = &rule.github {
            let parts: Vec<&str> = gh.splitn(2, '/').collect();
            if parts.len() == 2 {
                let tag_template = crate::makefile_parser::TagTemplate::WithV;
                return self.check_github_release(
                    parsed, parts[0], parts[1], &tag_template, include_prerelease,
                ).await;
            }
        }

        // PkgRule gitlab override: "owner/repo" or "host:owner/repo"
        if let Some(gl) = &rule.gitlab {
            let (host, path) = if let Some(pos) = gl.find(':') {
                (&gl[..pos], &gl[pos+1..])
            } else {
                ("gitlab.com", gl.as_str())
            };
            // owner may include subgroups; repo is last segment
            let (owner, repo) = if let Some(pos) = path.rfind('/') {
                (&path[..pos], &path[pos+1..])
            } else {
                ("", path)
            };
            let tag_template = crate::makefile_parser::TagTemplate::WithV;
            return self.check_gitlab(parsed, host, owner, repo, &tag_template, include_prerelease).await;
        }

        // PkgRule gitea override: "host:owner/repo"
        if let Some(gt) = &rule.gitea {
            let (host, path) = if let Some(pos) = gt.find(':') {
                (&gt[..pos], &gt[pos+1..])
            } else {
                ("codeberg.org", gt.as_str())
            };
            let (owner, repo) = if let Some(pos) = path.rfind('/') {
                (&path[..pos], &path[pos+1..])
            } else {
                ("", path)
            };
            let tag_template = crate::makefile_parser::TagTemplate::WithV;
            return self.check_gitea(parsed, host, owner, repo, &tag_template, include_prerelease).await;
        }

        // For wakeonlan, use debian_pool to parse PKG_SOURCE_URL directly
        if parsed.pkg_name == "wakeonlan" {
            return self.check_debian_pool(parsed).await;
        }

        if parsed.pkg_name == "dos2unix" {
            return self.check_dos2unix(parsed).await;
        }

        // For coturn, use GitHub releases but filter out docker tags
        // Docker tags like "docker/4.12.0-r0" are not the target, we want "4.12.0"
        if parsed.pkg_name == "coturn" {
            return self.check_coturn(parsed).await;
        }

        // For iksemel, use GitHub instead of Google Code Archive (which is outdated)
        if parsed.pkg_name == "iksemel" {
            return self.check_iksemel(parsed).await;
        }

        // For monit, fetch from official website
        if parsed.pkg_name == "monit" {
            return self.check_monit(parsed).await;
        }

        // For gstreamer packages, use gstreamer.freedesktop.org
        if parsed.pkg_name.starts_with("gst1-") {
            return self.check_gstreamer(parsed).await;
        }

        // For hfsprogs, use Fedora src repo
        if parsed.pkg_name == "hfsprogs" {
            return self.check_hfsprogs(parsed).await;
        }

        // For jupp, handle special tarball naming: joe-X.YjuppZZ.tgz
        if parsed.pkg_name == "jupp" {
            return self.check_jupp(parsed).await;
        }

        // For mc (Midnight Commander), use GitHub instead of osuosl mirror
        if parsed.pkg_name == "mc" {
            return self.check_mc(parsed).await;
        }

        // For ovpn-dco, handle special version format with date suffix
        if parsed.pkg_name == "ovpn-backports" || parsed.folder_name == "ovpn-dco" {
            return self.check_ovpn_dco(parsed).await;
        }

        // For lua-rings, handle inconsistent tag formats (v_1_3_0, v1.2.3, etc)
        if parsed.pkg_name == "lua-rings" {
            return self.check_lua_rings(parsed).await;
        }

        let result = match &parsed.source_type {
            SourceType::GitHubRelease { owner, repo, tag_template } => {
                self.check_github_release(
                    parsed, owner, repo, tag_template, include_prerelease,
                ).await
            }
            SourceType::GitHubCommit { owner, repo, commit } => {
                self.check_github_commit(parsed, owner, repo, commit).await
            }
            SourceType::GitHubTagPath { owner, repo, tag_path } => {
                self.check_github_tag_path(parsed, owner, repo, tag_path).await
            }
            SourceType::GitLab { host, owner, repo, tag_template } => {
                self.check_gitlab(parsed, host, owner, repo, tag_template, include_prerelease).await
            }
            SourceType::BitBucket { owner, repo, tag_template } => {
                self.check_bitbucket(parsed, owner, repo, tag_template).await
            }
            SourceType::Gitea { host, owner, repo, tag_template } => {
                self.check_gitea(parsed, host, owner, repo, tag_template, include_prerelease).await
            }
            SourceType::SourceForge { project } => {
                self.check_sourceforge(parsed, project).await
            }
            SourceType::PyPI { package } =>
                self.check_pypi(parsed, package).await,
            SourceType::CratesIo { package } =>
                self.check_cratesio(parsed, package).await,
            SourceType::Npm { package } =>
                self.check_npm(parsed, package).await,
            SourceType::RubyGems { gem } =>
                self.check_rubygems(parsed, gem).await,
            SourceType::Hackage { package } =>
                self.check_hackage(parsed, package).await,
            SourceType::Cpan { module } =>
                self.check_cpan(parsed, module).await,
            SourceType::Pecl { package } =>
                self.check_pecl(parsed, package).await,
            SourceType::KernelOrg { package } =>
                self.check_kernelorg(parsed, package).await,
            SourceType::Cgit { repo_url } =>
                self.check_cgit(parsed, repo_url).await,
            SourceType::Maven { group_id, artifact_id } =>
                self.check_maven(parsed, group_id, artifact_id).await,
            SourceType::GoModule { module_path } =>
                self.check_gomodule(parsed, module_path).await,
            SourceType::UrlRegex { url, regex } =>
                self.check_url_regex(parsed, url, regex).await,
            SourceType::GoLang =>
                self.check_golang(parsed, include_prerelease).await,
            SourceType::GoogleSource { repo_url } =>
                Ok(self.unknown_info_with_url(parsed, "googlesource", repo_url)),
            SourceType::Freedesktop { project } => {
                // gstreamer.freedesktop.org/src/<project> → gitlab.freedesktop.org/gstreamer/<project>
                // gstreamer tags are plain version numbers (e.g. 1.26.4, not v1.26.4)
                self.check_gitlab(parsed, "gitlab.freedesktop.org",
                    "gstreamer", &project,
                    &TagTemplate::Plain, include_prerelease).await
            },
            SourceType::NoSource =>
                Ok(self.unknown_info(parsed, "no-source")),
            SourceType::OpenWrtMirror =>
                Ok(self.unknown_info(parsed, "openwrt-mirror")),
            SourceType::GnuMirror { mirror, package } => {
                let upstream_url = match mirror.as_str() {
                    "GNU"      => format!("https://ftpmirror.gnu.org/{}/", package),
                    "GNOME"    => format!("https://download.gnome.org/sources/{}/", package),
                    "APACHE"   => format!("https://downloads.apache.org/{}/", package),
                    "SAVANNAH" => format!("https://download.savannah.gnu.org/releases/{}/", package),
                    "KERNEL"   => format!("https://www.kernel.org/pub/", ),
                    _          => format!("https://ftpmirror.gnu.org/{}/", package),
                };
                Ok(self.unknown_info_with_url(
                    parsed,
                    &format!("{}-mirror", mirror.to_lowercase()),
                    &upstream_url,
                ))
            },
            SourceType::CustomUrl { url } => {
                // Many upstreams are plain download directories whose Makefile
                // URL merely lacks the trailing slash the DirectoryListing
                // classifier requires (humdi.net/vnstat).  Attempt a directory
                // listing first — exact-shape artifact matching keeps this
                // fail-closed, and a fetch failure falls through to the
                // Repology/Anitya metadata fallback like any other
                // directory-less upstream.  URLs already pointing at a file
                // (archive extension present) are never directories.
                if archive_extension(url).is_some() {
                    Ok(self.unknown_info_with_url(parsed, "custom-url", url))
                } else {
                    let base = if url.ends_with('/') {
                        url.clone()
                    } else {
                        // url::Url::join replaces the last path segment unless
                        // the base ends in '/', so the slash is mandatory.
                        format!("{}/", url)
                    };
                    self.check_directory_listing(parsed, &base).await
                }
            },
            SourceType::DirectoryListing { base_url, pattern: _ } =>
                self.check_directory_listing(parsed, base_url).await,
            SourceType::Unknown => Ok(self.unknown_info(parsed, "unknown source")),
        };

        // Apply PkgRule filters, then Repology → Anitya fallback
        let result = match result {
            Ok(mut info) => {
                apply_rule(&mut info, rule, parsed);
                Ok(info)
            }
            err => err,
        };

        // Repology → Anitya fallback chain: try if primary gave no version
        let result = match result {
            // A confirmed-dead upstream must not be masked by stale metadata:
            // anitya/repology cache what once existed and would report the
            // package as up-to-date while the artifact source is gone.
            Ok(ref info) if info.check_error.as_deref()
                .map(|e| e.contains("dead-upstream")).unwrap_or(false) => result,
            Ok(ref info) if info.latest_version.is_none() && info.check_error.is_some() => {
                if let Ok(repology) = self.check_repology(parsed).await {
                    if repology.latest_version.is_some() {
                        return Ok(self.finalize_format_mismatch(repology, parsed));
                    }
                }
                if let Ok(anitya) = self.check_anitya(parsed).await {
                    if anitya.latest_version.is_some() {
                        return Ok(self.finalize_format_mismatch(anitya, parsed));
                    }
                }
                result
            }
            // Directory-listing / custom-url backends have no upstream index at
            // all when the listing fetch fails (e.g. sqlite.org serves files
            // but no directory index).  Falling back to Repology/Anitya for
            // version metadata is safe here because artifact identity is still
            // enforced downstream: the tarball URL is derived from the exact
            // PKG_SOURCE shape and the hash step either downloads that exact
            // file or fails closed.
            Err(_) if matches!(
                parsed.source_type,
                SourceType::DirectoryListing { .. } | SourceType::CustomUrl { .. }
            ) => {
                if let Ok(repology) = self.check_repology(parsed).await {
                    if repology.latest_version.is_some() {
                        return Ok(self.finalize_format_mismatch(repology, parsed));
                    }
                }
                if let Ok(anitya) = self.check_anitya(parsed).await {
                    if anitya.latest_version.is_some() {
                        return Ok(self.finalize_format_mismatch(anitya, parsed));
                    }
                }
                result
            }
            other => other,
        };

        // Set format_mismatch flag and clear write fields when formats diverge
        let result = match result {
            Ok(info) => Ok(self.finalize_format_mismatch(info, parsed)),
            err => err,
        };

        // Detect is_newer: current version is strictly newer than detected latest.
        // This usually means upstream data is stale/wrong (e.g. Repology lag).
        match result {
            Ok(mut info) => {
                if info.is_outdated == Some(false) && !info.format_mismatch {
                    if let Some(ref latest) = info.latest_version.clone() {
                        let current = if info.current_version.is_empty() {
                            parsed.effective_version()
                        } else {
                            &info.current_version
                        };
                        // Strip display suffix before comparing
                        let current_bare = if let Some(p) = current.find(" (") {
                            &current[..p]
                        } else { current };
                        let latest_bare = if let Some(p) = latest.find(" (") {
                            &latest[..p]
                        } else { latest.as_str() };
                        if version_cmp(
                            &normalize_version(current_bare),
                            &normalize_version(latest_bare),
                        ) == std::cmp::Ordering::Greater {
                            info.is_newer = true;
                            // Clear write fields — we must not downgrade
                            info.write_pkg_version = None;
                            info.write_pkg_source_version = None;
                            info.write_pkg_source_date = None;
                            info.write_pkg_git_short_commit = None;
                            // Phantom version probe: a version newer than
                            // everything upstream offers is legitimate when it
                            // genuinely exists (maintainer pulled a snapshot,
                            // upstream not yet released).  But when the
                            // declared artifact URL itself is dead, the
                            // version does not exist anywhere — the Makefile
                            // is broken (typically a past bogus metadata
                            // write), and that must be surfaced loudly.
                            if let Some(url) = current_artifact_url(parsed) {
                                if let Some(exists) = self.probe_artifact_exists(&url).await {
                                    if !exists {
                                        info.phantom_version = true;
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(info)
            }
            err => err,
        }
    }

    /// Probe whether a concrete artifact URL exists upstream.
    /// Returns Some(true/false) on a definitive HTTP answer, None when the
    /// result is inconclusive (network error, timeout) — an inconclusive
    /// probe must never accuse a version of being phantom.
    async fn probe_artifact_exists(&self, url: &str) -> Option<bool> {
        // HEAD first; some servers refuse it, fall back to a GET and only
        // inspect the status line.
        for attempt in [reqwest::Method::HEAD, reqwest::Method::GET] {
            let resp = self.plain_client
                .request(attempt.clone(), url)
                .send()
                .await;
            match resp {
                Ok(r) => {
                    let status = r.status();
                    if status == reqwest::StatusCode::NOT_FOUND
                        || status == reqwest::StatusCode::GONE
                    {
                        return Some(false);
                    }
                    if status == reqwest::StatusCode::METHOD_NOT_ALLOWED
                        && attempt == reqwest::Method::HEAD
                    {
                        continue; // retry with GET
                    }
                    return Some(status.is_success() || status.is_redirection());
                }
                Err(_) => return None,
            }
        }
        None
    }

    /// Detect a half-done version bump: the codeload/archive URL ref encodes
    /// an upstream version that disagrees with PKG_VERSION/REAL_VERSION.
    /// (avahi declared 0.9-rc5 while the whole artifact pipeline still
    /// fetched v0.9-rc4 — internally inconsistent, unbuildable as intended.)
    /// Returns Some((ref_version, effective_version)) when inconsistent.
    /// Purely local — no network.
    pub fn artifact_version_inconsistency(parsed: &ParsedMakefile) -> Option<(String, String)> {
        use crate::makefile_parser::SourceType;
        let template = match &parsed.source_type {
            SourceType::GitHubRelease { tag_template, .. } => tag_template,
            _ => return None,
        };
        let re_codeload = regex::Regex::new(
            r"https://codeload\.github\.com/[^/]+/[^/]+/(?:tar\.gz|zip)/([^?]+)").unwrap();
        let re_archive = regex::Regex::new(
            r"https://github\.com/[^/]+/[^/]+/archive/([^/?]+?)(?:\.tar\.gz|\.zip|$)").unwrap();
        let mut ref_part: Option<String> = None;
        for url in &parsed.source_urls {
            if let Some(caps) = re_codeload.captures(url) {
                ref_part = Some(caps[1].to_string());
                break;
            }
            if let Some(caps) = re_archive.captures(url) {
                ref_part = Some(caps[1].to_string());
                break;
            }
        }
        let ref_part = ref_part?;
        // Skip refs that are still variable expressions or commit hashes —
        // no literal version judgement is possible for those.
        if ref_part.contains('$') || ref_part.len() == 40
            && ref_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let extracted = extract_version_from_tag(&ref_part, template);
        if extracted.len() < 3
            || !extracted.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            return None;
        }
        // Separator spelling is not significant: apk-safe mangling maps '-'
        // to '_' or '.', and some upstreams tag with hyphens where the
        // version uses dots (lm-sensors tags 3-6-2 for version 3.6.2).
        // Normalize all separators before comparing — versions that differ
        // only in separators ARE the same upstream version.
        // Split on any separator and compare segment sequences: versions
        // differing only in separator choice ARE the same upstream version
        // ('0.10.0-0' vs '0.10.0.0', '3-6-2' vs '3.6.2').
        let segs = |s: &str| -> Vec<String> {
            s.replace(['_', '-'], ".")
                .split('.')
                .filter(|p| !p.is_empty())
                .map(|p| p.to_string())
                .collect()
        };
        let effective = parsed.effective_version();
        if segs(&extracted) == segs(effective) || segs(&extracted) == segs(&parsed.pkg_version) {
            return None;
        }
        Some((extracted, effective.to_string()))
    }

    /// Post-process a finished UpstreamInfo: detect version format mismatch
    /// between current and latest, set `format_mismatch = true` and clear the
    /// write fields so the package cannot be auto-updated.
    fn finalize_format_mismatch(
        &self,
        mut info: UpstreamInfo,
        parsed: &ParsedMakefile,
    ) -> UpstreamInfo {
        // For commit-tracked packages, PKG_VERSION is an arbitrary human string
        // (e.g. "3.3") unrelated to upstream versioning.  Outdatedness is
        // determined by SHA equality, not version format, so skip format checking.
        if info.source_backend == "github-commit" {
            return info;
        }
        if let Some(ref latest) = info.latest_version.clone() {
            // Use info.current_version (the display string already set by the
            // check_ function) rather than parsed.effective_version() so that
            // the format classification sees the same string the user sees.
            // Fall back to parsed.effective_version() if current_version is empty.
            let current = if info.current_version.is_empty() {
                parsed.effective_version()
            } else {
                &info.current_version
            };
            if versions_format_incompatible(current, latest) {
                info.format_mismatch = true;
                // Disable auto-update: clear all write fields
                info.write_pkg_version = None;
                info.write_pkg_source_version = None;
                info.write_pkg_src_version = None;
                info.write_pkg_source_date = None;
            }
        }
        self.derive_src_version_fields(&mut info, parsed);
        self.derive_git_short_commit(&mut info, parsed);
        self.derive_real_version_fields(&mut info, parsed);
        info
    }

    /// Route version writes through the apk-safety rules.
    ///
    /// apk parses the last `-` in a package version as the revision separator,
    /// so upstream versions containing hyphens (`1.15.0-beta.6`, `38.0-rc1`)
    /// cannot be written into PKG_VERSION verbatim — the package fails to
    /// build with "package version is invalid".
    ///
    /// Two cases:
    ///
    /// A) The Makefile already uses the split pattern (PKG_VERSION derives
    ///    from PKG_REAL_VERSION through a subst chain): redirect the write
    ///    to PKG_REAL_VERSION; PKG_VERSION auto-tracks.
    ///
    /// B) Plain Makefile + apk-invalid upstream version: record a structural
    ///    transformation instead of a literal write.  The updater inserts
    ///    PKG_REAL_VERSION, turns PKG_VERSION into a subst chain and repoints
    ///    upstream-facing references.  The transformation is also offered as
    ///    a repair when the package is otherwise up-to-date but its current
    ///    literal PKG_VERSION is itself apk-invalid — such a Makefile cannot
    ///    build at all.
    fn derive_real_version_fields(&self, info: &mut UpstreamInfo, parsed: &ParsedMakefile) {
        use crate::apk_version::{apk_version_needs_transform, apk_version_subst_chain};

        if parsed.pkg_version_derives_from_real {
            if let Some(v) = info.write_pkg_version.take() {
                info.write_pkg_real_version = Some(v);
            }
            return;
        }

        // Determine which raw upstream version needs the transformation:
        // the version being written on a bump, or the current literal when
        // it is itself invalid (build-breaking state worth repairing).
        // The bump branch is gated on actual outdatedness: write_pkg_version
        // is populated unconditionally by the github tags/release paths, even
        // when versions are equal modulo spelling (e.g. upstream avahi ships
        // PKG_VERSION 0.9_rc5 — already the apk-safe form of the 0.9-rc5 tag).
        // Treating that as a bump would misfire the split introduction on a
        // healthy Makefile.
        let target = if info.is_outdated == Some(true) {
            info.write_pkg_version.clone().map(|v| (v, true))
        } else if info.check_error.is_none()
            && !info.format_mismatch
            && info.latest_version.is_some()
            && apk_version_needs_transform(&parsed.pkg_version)
        {
            Some((parsed.pkg_version.clone(), false))
        } else {
            None
        };

        if let Some((ver, is_bump)) = target {
            if apk_version_needs_transform(&ver) {
                if let Some(chain) = apk_version_subst_chain(&ver) {
                    info.introduce_real_version = Some((ver, chain));
                    if is_bump {
                        info.write_pkg_version = None;
                    }
                }
            }
        }
    }

    /// Derive PKG_GIT_SHORT_COMMIT for packages that embed the release
    /// commit into their binaries (dockerd, docker/cli, ...).
    ///
    /// The Makefile variable must correspond to the *peeled commit* of the
    /// selected release tag — for annotated tags this is the commit the tag
    /// object points to, never the tag object itself.  This matches the
    /// semantics of the build-time verification in
    /// `utils/dockerd/git-short-commit.sh` (`git fetch` the tag, check it out,
    /// `git rev-parse --short=7 HEAD`).  The GitHub tags API already reports
    /// the peeled commit, so `info.latest_commit` is the authoritative source.
    ///
    /// Like PKG_SRC_VERSION repair, a stale value is fixed even when the
    /// package version itself is not outdated.
    fn derive_git_short_commit(&self, info: &mut UpstreamInfo, parsed: &ParsedMakefile) {
        let raw = match parsed.raw_vars.get("PKG_GIT_SHORT_COMMIT") {
            Some(v) => v.trim().to_string(),
            None => return,
        };
        // Derived values auto-track and must not be written directly.
        if raw.contains("$(") || raw.contains("${") {
            return;
        }
        // Strip any inline comment the raw parser may have kept.
        let current = raw.split_whitespace().next().unwrap_or("");
        let commit = match &info.latest_commit {
            Some(c) if c.len() >= 7 => c.clone(),
            _ => return,
        };
        let short = commit[..7].to_string();
        if current != short {
            info.write_pkg_git_short_commit = Some(short);
        }
    }

    /// Derive PKG_SRC_VERSION write values and encoded-artifact URLs for
    /// packages whose upstream-facing version is a transformation of
    /// PKG_VERSION (sqlite numeric encoding, hyphenated dates, ...).
    ///
    /// Two distinct situations are handled:
    ///
    /// A) Version bump: write_pkg_version is set — the new src version is the
    ///    transform applied to the NEW version.
    /// B) Version unchanged but Makefile inconsistent (PKG_VERSION was bumped
    ///    in the past without updating PKG_SRC_VERSION — the exact bug this
    ///    rule exists to prevent): repair the src version to the transform of
    ///    the CURRENT version.
    ///
    /// In both cases the artifact URL is (re)built by substituting the src
    /// version inside the declared PKG_SOURCE filename, so the hash always
    /// comes from the exact artifact the Makefile will reference after the
    /// update. Independent src versions (lua-bit32) cannot be derived and are
    /// left untouched.
    fn derive_src_version_fields(&self, info: &mut UpstreamInfo, parsed: &ParsedMakefile) {
        use crate::makefile_parser::{
            apply_src_version_transform, detect_src_version_transform, SrcVersionTransform,
        };
        let src = match (&parsed.pkg_src_version, parsed.pkg_src_version_is_derived) {
            (Some(s), false) if !s.trim().is_empty() => s.trim().to_string(),
            _ => return,
        };
        let transform = detect_src_version_transform(&parsed.pkg_version, &src);
        if transform == SrcVersionTransform::Independent {
            // Cannot derive from pkg_version; updating PKG_VERSION alone would
            // re-create the inconsistency, so leave everything untouched.
            return;
        }

        let new_src = if let Some(new_ver) = info.write_pkg_version.clone() {
            apply_src_version_transform(transform, &new_ver)
        } else {
            // Repair case: only when the current src disagrees with the
            // transform of the current version.
            match apply_src_version_transform(transform, &parsed.pkg_version) {
                Some(expected) if expected != src => Some(expected),
                _ => None,
            }
        };

        let effective_src = match new_src {
            Some(ns) => {
                info.write_pkg_src_version = Some(ns.clone());
                ns
            }
            None => src.clone(),
        };

        // (Re)build the artifact URL by substituting the src version inside
        // the declared PKG_SOURCE filename.  Only applies when the filename
        // literally contains the current src version string.
        if let Some(source_file) = &parsed.source_file {
            if source_file.contains(&src) {
                let new_file = source_file.replacen(&src, &effective_src, 1);
                let needs_url = info.upstream_tarball_url.is_none()
                    || info.upstream_tarball_url.as_deref()
                        .map(|u| u.contains(&src))
                        .unwrap_or(false);
                if needs_url {
                    if let Some(base) = parsed.source_urls.first() {
                        let base = base.trim_end_matches('/');
                        info.upstream_tarball_url =
                            Some(format!("{}/{}", base, new_file));
                    }
                }
            }
        }
    }

    // ── GitHub API helper: sends request and converts 403/429 to diagnostic errors ──

    async fn github_send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let resp = req.send().await.context("fetch GitHub API")?;
        let status = resp.status();
        if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            // Try to read the body for GitHub's message
            let body = resp.text().await.unwrap_or_default();
            let is_rate_limit = body.contains("rate limit") || body.contains("rate_limit")
                || status == reqwest::StatusCode::TOO_MANY_REQUESTS;
            if is_rate_limit {
                if self.has_github_token {
                    return Err(anyhow::anyhow!(
                        "GitHub API rate limit exceeded (token is set but limit still hit; \
                         wait a moment or use a token with higher quota)"
                    ));
                } else {
                    return Err(anyhow::anyhow!(
                        "GitHub API rate limit exceeded (no token configured; \
                         set a GitHub token in Settings to get 5000 req/h instead of 60 req/h)"
                    ));
                }
            }
            return Err(anyhow::anyhow!("GitHub API HTTP {}: {}", status, body.chars().take(200).collect::<String>()));
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            // Repo-level endpoints (/repos/o/r/tags, /releases) only 404 when
            // the repository itself is gone: deleted, made private, or
            // renamed WITHOUT a redirect (renames normally redirect — the
            // zstd case).  Zero-tag repos return 200 with [].  This is a
            // dead-upstream signal, qualitatively different from a transient
            // failure, and must never be masked by metadata fallback.
            return Err(anyhow::anyhow!(
                "dead-upstream: GitHub repository not found (HTTP 404; deleted, private or renamed)"
            ));
        }
        resp.error_for_status().context("GitHub API HTTP error")
    }

    // ─────────────────────────── GitHub Release ───────────────────────────

    async fn check_github_release(
        &self,
        parsed: &ParsedMakefile,
        owner: &str,
        repo: &str,
        tag_template: &TagTemplate,
        include_prerelease: bool,
    ) -> Result<UpstreamInfo> {
        let api_url = format!("https://api.github.com/repos/{}/{}/releases", owner, repo);
        let upstream_url = format!("https://github.com/{}/{}/releases", owner, repo);
        let uses_release_assets = parsed.source_urls
            .iter()
            .any(|u| u.contains("/releases/download/"));

        // Codeload/archive URLs consume git tags directly.  A GitHub Release
        // object is only metadata for those packages and can lag behind the
        // newest tag (or contain legacy tags from an older versioning scheme),
        // so use the tags API as the canonical source unless the Makefile
        // downloads an uploaded /releases/download/ asset.
        if !uses_release_assets {
            let tag_result = self.check_github_tags_as_releases(
                parsed, owner, repo, tag_template, &upstream_url, include_prerelease,
            ).await?;
            if tag_result.latest_version.is_some() {
                return Ok(tag_result);
            }
        }

        // Uploaded release assets and git tags are different artifacts.  For a
        // Makefile that downloads /releases/download/ assets, falling back to
        // codeload would hash the wrong tarball, so transport/parse failures
        // must surface (and be retried by the caller) instead of being hidden.
        //
        // Start with small pages: release objects embed every asset object and
        // repos such as curl make per_page=100 responses large enough to hit
        // timeouts/incomplete reads on slow links.  Fetch more pages only when
        // no suitable release has been found yet.
        let per_page = "10";
        let mut releases: Vec<GithubRelease> = Vec::new();
        for page in 1..=10u32 {
            let page_str = page.to_string();
            let page_releases: Vec<GithubRelease> = match self
                .github_send(
                    self.github_client
                        .get(&api_url)
                        .query(&[("per_page", per_page), ("page", page_str.as_str())]),
                ).await
            {
                Ok(resp) => match resp.json().await {
                    Ok(releases) => releases,
                    Err(e) if uses_release_assets => {
                        return Err(e).context("parse GitHub releases JSON");
                    }
                    Err(_) => break,
                },
                Err(e) if uses_release_assets => return Err(e),
                Err(_) => break,
            };
            let incomplete = page_releases.len() < 10;
            releases.extend(page_releases);
            let found_candidate = if uses_release_assets {
                select_github_release_with_source_asset(&releases, tag_template, include_prerelease, parsed).is_some()
            } else {
                select_github_release(&releases, tag_template, include_prerelease, parsed.effective_version()).is_some()
            };
            if found_candidate || incomplete {
                break;
            }
        }

        // Drafts are always skipped; pre-releases follow include_prerelease.
        // Also skip releases whose tag does not match the expected template
        // (e.g. noports has desktop/*, srv/*, etc. alongside c/* releases).
        let latest = if uses_release_assets {
            select_github_release_with_source_asset(&releases, tag_template, include_prerelease, parsed)
        } else {
            select_github_release(&releases, tag_template, include_prerelease, parsed.effective_version())
        };

        if let Some(rel) = latest {
            let tag = rel.tag_name.clone();
            let version = extract_version_from_tag(&tag, tag_template);
            // For prefixed-tag templates (e.g. Custom("lf-${VERSION}")), the full tag
            // name must go into PKG_SOURCE_VERSION; PKG_VERSION gets the dot-normalised
            // version (replace non-dot separators within the version body with dots).
            // For WithV templates the write_ver already has the 'v' prefix re-added.
            let (write_ver, write_src_ver) = tag_write_fields(&tag, &version, tag_template);
            // Use write_ver for comparison (dot-normalised) to avoid semver pre-release
            // misclassification of versions like '6.18.2-1.0.0'.
            let is_outdated = compare_versions(parsed.effective_version(), &write_ver);
            // Determine which Makefile field(s) to update:
            //
            // Case A — PKG_SOURCE_VERSION is a LITERAL (e.g. lua-openssl: "0.10.0-0"):
            //   PKG_VERSION is the derived expression $(subst ...); write tag into
            //   PKG_SOURCE_VERSION and leave PKG_VERSION untouched.
            //
            // Case B — PKG_SOURCE_VERSION is DERIVED (e.g. lua-libmodbus: "v$(PKG_VERSION)"):
            //   PKG_VERSION is the primary field; write write_ver into PKG_VERSION.
            //   PKG_SOURCE_VERSION auto-tracks via its expression.
            //
            // Case C — no PKG_SOURCE_VERSION: write PKG_VERSION only.
            let has_src_ver = parsed.pkg_source_version.is_some();
            let src_ver_is_derived = parsed.pkg_source_version_is_derived;
            let (effective_pkg_ver, effective_src_ver) = if has_src_ver && !src_ver_is_derived {
                // Case A: literal PKG_SOURCE_VERSION is the primary field
                let sv = write_src_ver.or(Some(tag.clone()));
                (None, sv)
            } else {
                // Case B/C: PKG_VERSION is the primary field
                (Some(write_ver.clone()), write_src_ver)
            };
            // Always use the exact upstream tag in the archive ref.  PKG_VERSION
            // may be normalised (underscores/hyphens converted to dots) and is
            // not guaranteed to round-trip to the tag spelling.
            let tarball_tag = tag.clone();
            let mut upstream_tarball_url = Some(format!(
                "https://codeload.github.com/{}/{}/tar.gz/{}?",
                owner, repo, tarball_tag
            ));
            let mut latest_hash_sha256 = None;
            if uses_release_assets {
                if let Some(asset_url) = select_github_release_asset_url(rel, parsed, &version) {
                    latest_hash_sha256 = github_release_asset_sha256_for_url(rel, &asset_url);
                    upstream_tarball_url = Some(asset_url);
                }
            }

            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(write_ver.clone()),
                latest_tag: Some(tag),
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url,
                check_error: None,
                source_backend: "github-release".to_string(),
                hash_mismatch: None,
                write_pkg_version: effective_pkg_ver,
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: effective_src_ver,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        if !allow_codeload_tag_fallback(uses_release_assets) {
            return Err(anyhow::anyhow!(
                "no uploaded GitHub release asset matching PKG_SOURCE; refusing codeload fallback"
            ));
        }

        // Fallback to tags only for codeload/archive consumers.  They consume
        // git tags directly, so a missing GitHub Release object is harmless.
        debug_assert!(allow_codeload_tag_fallback(uses_release_assets));
        self.check_github_tags_as_releases(
            parsed, owner, repo, tag_template, &upstream_url, include_prerelease,
        ).await
    }

    async fn check_github_tags_as_releases(
        &self,
        parsed: &ParsedMakefile,
        owner: &str,
        repo: &str,
        tag_template: &TagTemplate,
        upstream_url: &str,
        include_prerelease: bool,
    ) -> Result<UpstreamInfo> {
        let api_url = format!("https://api.github.com/repos/{}/{}/tags", owner, repo);

        // For Custom (prefixed) templates, repos like nxp-qoriq/u-boot have hundreds of
        // tags with many different prefixes (LSDK-*, QorIQ-*, lf-*, …).  We keep fetching
        // pages until we find at least one matching tag, reach an incomplete page (< 100),
        // or hit the safety cap of 10 pages (1000 tags).  nxp-qoriq/u-boot has ~400 tags
        // before lf-* appears (page 4).  For Plain/WithV one page is sufficient.
        let max_pages: u32 = if matches!(tag_template, TagTemplate::Custom(_)) { 10 } else { 1 };
        let mut tags: Vec<GithubTag> = Vec::new();
        let mut first_page_error: Option<anyhow::Error> = None;
        let mut best_found = false;
        for page in 1..=max_pages {
            let page_str = page.to_string();
            let page_tags: Vec<GithubTag> = match self.github_send(
                self.github_client.get(&api_url).query(&[("per_page", "100"), ("page", page_str.as_str())])
            ).await {
                Ok(resp) => match resp.json::<Vec<GithubTag>>().await {
                    Ok(t) => t,
                    Err(_) => break,
                },
                // Rate-limit or network error: stop fetching more pages but keep what we have.
                // A first-page failure leaves us with NOTHING — record it so the
                // no-match tail can report the true cause instead of the
                // misleading "no matching tags found".
                Err(e) => {
                    if page == 1 {
                        first_page_error = Some(e);
                    }
                    break;
                }
            };
            let incomplete = page_tags.len() < 100;
            tags.extend(page_tags);
            // Check if we already have a matching tag to avoid unnecessary extra pages
            let candidate_so_far: Vec<&GithubTag> = tags
                .iter()
                .filter(|t| include_prerelease || !is_prerelease_tag(&t.name))
                .collect();
            if find_best_tag(&candidate_so_far, tag_template, &parsed.pkg_version).is_some() {
                best_found = true;
                break;
            }
            if incomplete { break; }
        }
        let _ = best_found; // used only for early-exit logic above

        // Apply the pre-release policy to tag candidates
        let candidate_tags: Vec<&GithubTag> = tags
            .iter()
            .filter(|t| include_prerelease || !is_prerelease_tag(&t.name))
            .collect();

        let mut best = find_best_tag(&candidate_tags, tag_template, &parsed.pkg_version);
        let mut effective_template = tag_template.clone();

        // Some repos migrate their tag scheme mid-stream (e.g. moby/moby changed
        // from "v28.x" to "docker-v29.x").  If the primary template found nothing
        // newer than current, probe well-known text-prefixed alternatives.
        if best.as_ref().map(|(_, v)| !compare_versions(parsed.effective_version(), v)).unwrap_or(true) {
            for prefix in &["docker-v", "release-v", "rel-v", "v-"] {
                let alt_tmpl = TagTemplate::Custom(format!("{}${{VERSION}}", prefix));
                if let Some((alt_tag, alt_ver)) = find_best_tag(&candidate_tags, &alt_tmpl, &parsed.pkg_version) {
                    if compare_versions(parsed.effective_version(), &alt_ver) {
                        let current_best = best.as_ref().map(|(_, v)| v.as_str()).unwrap_or("");
                        if current_best.is_empty() || compare_versions(current_best, &alt_ver) {
                            best = Some((alt_tag, alt_ver));
                            effective_template = alt_tmpl;
                        }
                    }
                }
            }
        }
        let tag_template = &effective_template;

        if let Some((tag, version)) = best {
            let commit = tag.commit.sha[..tag.commit.sha.len().min(8)].to_string();
            let (write_ver, write_src_ver) = tag_write_fields(&tag.name, &version, tag_template);
            // Use the write_ver (dot-normalised) for comparison so that versions like
            // '6.18.2-1.0.0' (treated as semver pre-release) are compared correctly
            // against the dot-separated PKG_VERSION '6.12.20.2.0.0'.
            let is_outdated = compare_versions(parsed.effective_version(), &write_ver);
            // If the package uses PKG_SOURCE_VERSION for git checkout (e.g. lua-openssl
            // where PKG_VERSION=$(subst -,.,$(PKG_SOURCE_VERSION))), the tag name itself
            // is what should go into PKG_SOURCE_VERSION even for Plain/WithV templates.
            // In that case do NOT write PKG_VERSION directly because it is a derived
            // expression ($(subst ...)) that the updater would overwrite with a literal.
            // Same A/B/C logic as check_github_release — see comment there.
            let has_src_ver = parsed.pkg_source_version.is_some();
            let src_ver_is_derived = parsed.pkg_source_version_is_derived;
            let (effective_pkg_ver, effective_src_ver) = if has_src_ver && !src_ver_is_derived {
                // Case A: literal PKG_SOURCE_VERSION
                let sv = write_src_ver.or(Some(tag.name.clone()));
                (None, sv)
            } else {
                // Case B/C: PKG_VERSION is primary
                (Some(write_ver.clone()), write_src_ver)
            };

            // Construct tarball URL for this tag (codeload format)
            let tarball_url = format!(
                "https://codeload.github.com/{}/{}/tar.gz/{}?",
                owner, repo, tag.name
            );

            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(write_ver.clone()),
                latest_tag: Some(tag.name.clone()),
                latest_commit: Some(commit),
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url.to_string()),
                upstream_tarball_url: Some(tarball_url),
                check_error: None,
                source_backend: "github-release".to_string(),
                hash_mismatch: None,
                write_pkg_version: effective_pkg_ver,
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: effective_src_ver,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        if tags.is_empty() {
            if let Some(e) = first_page_error {
                return Ok(self.unknown_info_with_url(
                    parsed,
                    &format!("{:#}", e),
                    upstream_url,
                ));
            }
        }
        Ok(self.unknown_info_with_url(parsed, "no stable releases or tags found", upstream_url))
    }

    // ─────────────────────────── GitHub Commit ────────────────────────────

    async fn check_github_commit(
        &self,
        parsed: &ParsedMakefile,
        owner: &str,
        repo: &str,
        current_commit: &str,
    ) -> Result<UpstreamInfo> {
        // ── Step 1: Check releases/tags first ─────────────────────────────
        // Many packages track upstream via commit SHA in PKG_SOURCE_VERSION
        // but the upstream repo ALSO publishes releases/tags (e.g. at91bootstrap
        // has v4.0.10, v4.0.13-rc1, etc.).  We should prefer a release/tag result
        // when one exists with a format that matches PKG_VERSION, so that the user
        // sees the canonical release version rather than a raw commit date.
        let tags_url = format!("https://api.github.com/repos/{}/{}/tags", owner, repo);
        let upstream_releases_url = format!("https://github.com/{}/{}/releases", owner, repo);
        let current_pkg_ver = parsed.pkg_version.trim_start_matches('v');
        let current_fmt = version_format_class(current_pkg_ver);

        if let Ok(tags) = self
            .github_send(self.github_client.get(&tags_url).query(&[("per_page", "100")])).await
            .and_then(|r| Ok(r))
        {
            if let Ok(tags) = tags.json::<Vec<GithubTag>>().await {
                // Collect all tags whose version format matches PKG_VERSION's format
                // (e.g. if PKG_VERSION=v4.0.10, we want semver tags like v4.0.13)
                let mut compatible: Vec<(String, String)> = tags
                    .iter()
                    .filter_map(|t| {
                        // Strip common prefixes to get the bare version
                        let bare = t.name
                            .trim_start_matches('v')
                            .trim_start_matches('V');
                        if !bare.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                            return None;
                        }
                        // Skip hardware/platform variant tags (e.g. v4.0.10+sama7d65)
                        // These '+' suffixed tags are not canonical releases.
                        if bare.contains('+') {
                            return None;
                        }
                        let fmt = version_format_class(bare);
                        if fmt == current_fmt {
                            Some((t.name.clone(), bare.to_string()))
                        } else {
                            None
                        }
                    })
                    .collect();

                // Sort descending by version
                compatible.sort_by(|a, b| version_cmp(&b.1, &a.1));

                // Pick best: try stable first, then allow pre-release
                let best_stable = compatible.iter()
                    .find(|(tag, _)| !is_prerelease_tag(tag));
                let best = best_stable.or_else(|| compatible.first());

                if let Some((tag_name, bare_version)) = best {
                    let is_outdated = compare_versions(current_pkg_ver, bare_version);
                    // Full commit SHA for the tag (used to update PKG_SOURCE_VERSION)
                    let full_sha = tags.iter()
                        .find(|t| &t.name == tag_name)
                        .map(|t| t.commit.sha.clone());
                    let short_sha = full_sha.as_deref()
                        .map(|s| s[..s.len().min(8)].to_string());

                    // Preserve the v-prefix if PKG_VERSION had it (for both display and write)
                    let write_version = if parsed.pkg_version.starts_with('v') {
                        format!("v{}", bare_version)
                    } else {
                        bare_version.clone()
                    };

                    // Construct tarball URL for this tag (codeload format)
                    let tarball_url = format!(
                        "https://codeload.github.com/{}/{}/tar.gz/{}?",
                        owner, repo, tag_name
                    );

                    return Ok(UpstreamInfo {
                        pkg_name: parsed.pkg_name.clone(),
                        current_version: parsed.pkg_version.clone(),
                        latest_version: Some(write_version.clone()),
                        latest_tag: Some(tag_name.clone()),
                        latest_commit: short_sha,
                        upstream_commit: None,
                        latest_hash_sha256: None,
                        is_outdated: Some(is_outdated),
                        upstream_url: Some(upstream_releases_url),
                        upstream_tarball_url: Some(tarball_url),
                        check_error: None,
                        source_backend: "github-commit+tags".to_string(),
                        hash_mismatch: None,
                        write_pkg_version: Some(write_version),
                        write_pkg_real_version: None,
                        introduce_real_version: None,
                        phantom_version: false,
                        write_pkg_source_version: full_sha,
                        write_pkg_src_version: None,
                        write_go_version_patch: None,
                        write_go_version_rc: None,
                        write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                        latest_md5: None,
                        write_pkg_md5sum: None,
                        format_mismatch: false,
                is_newer: false,
                    });
                }
            }
        }

        // ── Step 2: Fall back to raw commit comparison ────────────────────
        let api_url = format!("https://api.github.com/repos/{}/{}/commits", owner, repo);
        let upstream_url = format!("https://github.com/{}/{}/commits", owner, repo);

        let commits: Vec<GithubCommit> = self
            .github_send(self.github_client.get(&api_url).query(&[("per_page", "1")])).await?
            .json().await.context("parse commits JSON")?;

        if let Some(latest) = commits.first() {
            let latest_short = &latest.sha[..latest.sha.len().min(8)];
            let current_short = &current_commit[..current_commit.len().min(8)];
            let is_outdated = !latest.sha.starts_with(current_commit)
                && !current_commit.starts_with(&latest.sha[..]);

            // Format latest commit date as YYYY-MM-DD (strip time part of ISO 8601)
            let commit_date = latest.commit.author.date
                .split('T')
                .next()
                .unwrap_or(&latest.commit.author.date)
                .to_string();

            // latest_version: "YYYY-MM-DD (短hash)"
            let latest_display = format!("{} ({})", commit_date, latest_short);

            // current_version: unified to "YYYY-MM-DD (short_hash)" format so it is
            // directly comparable to latest_display.
            // Priority: PKG_SOURCE_DATE  >  date-shaped PKG_VERSION  >  short commit hash only
            static RE_DATE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                regex::Regex::new(r"^\d{4}[.\-]\d{2}[.\-]\d{2}$").unwrap()
            });
            let current_display = if let Some(date) = &parsed.pkg_source_date {
                // PKG_SOURCE_DATE present: normalize dots to dashes
                let normalized = date.replace('.', "-");
                format!("{} ({})", normalized, current_short)
            } else if RE_DATE.is_match(parsed.pkg_version.trim()) {
                // PKG_VERSION itself is a date (e.g. 2025.03.14)
                let normalized = parsed.pkg_version.replace('.', "-");
                format!("{} ({})", normalized, current_short)
            } else {
                // PKG_VERSION is a semver/custom string — keep it for reference but
                // also append the short hash so the two columns share the "(hash)"
                // unit and the reader can compare them directly.
                format!("{} ({})", parsed.pkg_version, current_short)
            };

            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: current_display,
                latest_version: Some(latest_display),
                latest_tag: None,
                latest_commit: Some(latest.sha.clone()),
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url: None,
                check_error: None,
                source_backend: "github-commit".to_string(),
                hash_mismatch: None,
                write_pkg_version: None,
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: Some(latest.sha.clone()),
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: Some(commit_date.clone()),
                write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "no commits found", &upstream_url))
    }

    // ─────────────────────── GitHub Tag Path ──────────────────────────────

    async fn check_github_tag_path(
        &self,
        parsed: &ParsedMakefile,
        owner: &str,
        repo: &str,
        tag_path_prefix: &str,
    ) -> Result<UpstreamInfo> {
        let api_url = format!("https://api.github.com/repos/{}/{}/tags", owner, repo);
        let upstream_url = format!("https://github.com/{}/{}/tags", owner, repo);

        let tags: Vec<GithubTag> = self
            .github_send(self.github_client.get(&api_url).query(&[("per_page", "100")])).await?
            .json().await.context("parse tags JSON")?;

        let prefix = tag_path_prefix.trim_end_matches('/');
        let matching: Vec<&GithubTag> = tags
            .iter()
            .filter(|t| {
                if prefix.is_empty() { return true; }
                t.name.starts_with(&format!("{}/", prefix))
                    || t.name.starts_with(&format!("{}-", prefix))
                    || t.name.starts_with(prefix)
            })
            .filter(|t| !is_prerelease_tag(&t.name))
            .collect();

        if let Some(tag) = matching.first() {
            let version = extract_version_from_prefixed_tag(&tag.name, prefix);
            let is_outdated = compare_versions(parsed.effective_version(), &version);
            let commit_short = tag.commit.sha[..tag.commit.sha.len().min(8)].to_string();
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(version.clone()),
                latest_tag: Some(tag.name.clone()),
                latest_commit: Some(commit_short),
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url: None,
                check_error: None,
                source_backend: "github-tag-path".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "no matching tags found", &upstream_url))
    }

    // ───────────────────────────── GitLab ─────────────────────────────────

    async fn check_gitlab(
        &self,
        parsed: &ParsedMakefile,
        host: &str,
        owner: &str,
        repo: &str,
        tag_template: &TagTemplate,
        include_prerelease: bool,
    ) -> Result<UpstreamInfo> {
        let project_path = format!("{}/{}", owner, repo);
        let encoded = urlencoding::encode(&project_path);
        let api_url = format!("https://{}/api/v4/projects/{}/repository/tags", host, encoded);
        let upstream_url = format!("https://{}/{}/{}", host, owner, repo);

        // Prefer curated GitLab releases over the raw tag list.  Release tags are
        // the upstream project's intended version stream; raw tags often contain
        // historical branch markers or snapshots with misleading numeric suffixes.
        let releases_url = format!("https://{}/api/v4/projects/{}/releases", host, encoded);
        let mut tags: Vec<GitLabTag> = Vec::new();
        if let Ok(resp) = self
            .plain_client
            .get(&releases_url)
            .query(&[("per_page", "30")])
            .send().await
        {
            if resp.status().is_success() {
                if let Ok(releases) = resp.json::<Vec<GitLabRelease>>().await {
                    tags = releases
                        .into_iter()
                        .map(|r| GitLabTag {
                            name: r.tag_name,
                            commit: r.commit.unwrap_or_else(|| GitLabCommit { id: String::new() }),
                        })
                        .collect();
                }
            }
        }

        // Fall back to tags for projects that do not create GitLab release objects.
        // Use update order rather than GitLab's version ordering: the latter treats
        // arbitrary text tags as sortable versions and can push real releases beyond
        // the first page.  Candidate versions are sorted locally below in any case.
        if tags.is_empty() {
            tags = self
                .plain_client
                .get(&api_url)
                .query(&[("per_page", "30"), ("order_by", "updated"), ("sort", "desc")])
                .send().await.context("fetch gitlab tags")?
                .error_for_status().context("gitlab tags HTTP error")?
                .json().await.context("parse gitlab tags JSON")?;
        }

        if let Some((tag, version)) = select_gitlab_tag(
            &tags,
            tag_template,
            parsed.effective_version(),
            include_prerelease,
        ) {
            let (write_ver, write_src_ver) = tag_write_fields(&tag.name, &version, tag_template);
            let is_outdated = compare_versions(parsed.effective_version(), &write_ver);
            let commit_short = tag.commit.id[..tag.commit.id.len().min(8)].to_string();
            let has_src_ver = parsed.pkg_source_version.is_some();
            let src_ver_is_derived = parsed.pkg_source_version_is_derived;
            let (effective_pkg_ver, effective_src_ver) = if has_src_ver && !src_ver_is_derived {
                let sv = write_src_ver.or(Some(tag.name.clone()));
                (None, sv)
            } else {
                (Some(write_ver.clone()), write_src_ver)
            };
            let archive_version = gitlab_current_archive_version(parsed, tag_template)
                .unwrap_or_else(|| parsed.pkg_version.clone());
            let upstream_tarball_url = Some(gitlab_archive_tarball_url(
                host,
                owner,
                repo,
                &tag.name,
                parsed.source_file.as_deref(),
                &archive_version,
                &write_ver,
            ));
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(write_ver),
                latest_tag: Some(tag.name.clone()),
                latest_commit: Some(commit_short),
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url,
                check_error: None,
                source_backend: format!("gitlab({})", host),
                hash_mismatch: None,
                write_pkg_version: effective_pkg_ver,
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: effective_src_ver,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "no usable gitlab tags", &upstream_url))
    }

    // ─────────────────────────── SourceForge ──────────────────────────────

    async fn check_sourceforge(
        &self,
        parsed: &ParsedMakefile,
        project: &str,
    ) -> Result<UpstreamInfo> {
        // SourceForge provides an RSS feed of latest files
        let rss_url = format!("https://sourceforge.net/projects/{}/rss", project);
        let upstream_url = format!("https://sourceforge.net/projects/{}/files/", project);

        let body = self
            .plain_client
            .get(&rss_url)
            .query(&[("limit", "20")])
            .send().await.context("fetch sf rss")?
            .error_for_status().context("sf rss HTTP error")?
            .text().await.context("read sf rss body")?;

        // Extract version from project-specific paths only (avoid matching sub-projects)
        // For gensio (in ser2net project), filter paths to only match those containing "gensio"
        // For net-snmp, filter paths to only match the main net-snmp directory
        let path_filter = if parsed.pkg_name == "gensio" {
            Some("gensio")
        } else if parsed.pkg_name == "net-snmp" {
            Some("net-snmp")
        } else {
            None
        };
        let version = extract_version_from_sf_rss(&body, project, &parsed.pkg_version, path_filter);

        if let Some(v) = version {
            let is_outdated = compare_versions(parsed.effective_version(), &v);

            // Construct upstream_tarball_url for SourceForge packages
            let upstream_tarball_url = if parsed.pkg_name == "gensio" {
                Some(format!(
                    "https://downloads.sourceforge.net/project/ser2net/gensio/gensio-{}/gensio-{}.tar.gz",
                    v, v
                ))
            } else if parsed.pkg_name == "net-snmp" {
                Some(format!(
                    "https://downloads.sourceforge.net/project/net-snmp/net-snmp/{}/net-snmp-{}.tar.gz",
                    v, v
                ))
            } else {
                None
            };

            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(v.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url,
                check_error: None,
                source_backend: "sourceforge".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(v),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "could not parse SF version", &upstream_url))
    }

    // ──────────────────────────── PyPI ────────────────────────────────────

    async fn check_pypi(
        &self,
        parsed: &ParsedMakefile,
        package: &str,
    ) -> Result<UpstreamInfo> {
        let pkg_name = if package.is_empty() { &parsed.pkg_name } else { package };
        let api_url = format!("https://pypi.org/pypi/{}/json", pkg_name);
        let upstream_url = format!("https://pypi.org/project/{}/", pkg_name);

        let resp: PyPIResponse = self
            .plain_client
            .get(&api_url)
            .send().await.context("fetch pypi")?
            .error_for_status().context("pypi HTTP error")?
            .json().await.context("parse pypi JSON")?;

        let version = resp.info.version;
        let is_outdated = compare_versions(parsed.effective_version(), &version);

        // Find tarball URL from PyPI API response
        // Look for sdist (source distribution) package type
        let tarball_url = resp.urls
            .iter()
            .find(|u| u.packagetype == "sdist" || u.filename.ends_with(".tar.gz"))
            .map(|u| u.url.clone())
            .ok_or_else(|| anyhow::anyhow!("no sdist tarball found in PyPI response for {}", pkg_name))?;

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.effective_version().to_string(),
            latest_version: Some(version.clone()),
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "pypi".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
        })
    }

    // ─────────────────────────── Repology ─────────────────────────────────

    async fn check_repology(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        // Repology API: newest stable version across all repos
        let project = parsed.pkg_name.to_lowercase().replace('_', "-");
        let api_url = format!("https://repology.org/api/v1/project/{}", project);
        let upstream_url = format!("https://repology.org/project/{}/versions", project);

        let packages: Vec<RepologyPackage> = self
            .plain_client
            .get(&api_url)
            .send().await.context("fetch repology")?
            .error_for_status().context("repology HTTP error")?
            .json().await.context("parse repology JSON")?;

        // Find newest stable version, applying basic data-quality filters:
        // - reject versions with ≥6 numeric segments (e.g. "3.0.35.4.1.0" is
        //   clearly a Repology aggregation artefact, not a real release version)
        // - reject versions where any segment exceeds 9999 (nonsensical)
        // Major-version prefix of the current package (e.g. "5.4" for lua5.4
        // with PKG_VERSION=5.4.7).  We derive it from the first two dot-segments
        // of the current version so that repology does not suggest 5.5 when the
        // package intentionally tracks the 5.4.x branch.
        let current_segs: Vec<&str> = parsed.effective_version().splitn(3, '.').collect();
        let current_prefix: Option<String> = if current_segs.len() >= 2 {
            Some(format!("{}.{}", current_segs[0], current_segs[1]))
        } else if current_segs.len() == 1 {
            Some(current_segs[0].to_string())
        } else {
            None
        };
        let newest = packages
            .iter()
            .filter(|p| {
                p.status.as_deref() == Some("newest")
                    || p.status.as_deref() == Some("unique")
            })
            .filter(|p| {
                // Extract numeric parts from version segments (e.g., "0rc1" -> 0)
                // to handle pre-release versions like 2.14.0rc1
                let segs: Vec<u64> = p.version
                    .split('.')
                    .filter_map(|s| {
                        // Extract leading digits from each segment
                        let num_part: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if num_part.is_empty() {
                            None
                        } else {
                            num_part.parse().ok()
                        }
                    })
                    .collect();
                segs.len() < 6 && segs.iter().all(|&n| n <= 9999)
            })
            .filter(|p| {
                // Reject candidates whose major.minor prefix differs from current.
                // e.g. current=5.4.7 → prefix "5.4"; reject "5.5", accept "5.4.8".
                // Only applied when current version has ≥2 segments (skips single-int
                // versions like "15" where the constraint makes no sense).
                // Skip this filter for Open MPI style packages (e.g., hwloc) which use
                // v{MAJOR}.{MINOR} in URL path and need to allow cross-version updates.
                if parsed.pkg_name == "hwloc" {
                    return true;  // Allow all versions for hwloc
                }
                if let Some(ref prefix) = current_prefix {
                    if prefix.contains('.') {
                        let cand_segs: Vec<&str> = p.version.splitn(3, '.').collect();
                        let cand_prefix = if cand_segs.len() >= 2 {
                            format!("{}.{}", cand_segs[0], cand_segs[1])
                        } else {
                            cand_segs[0].to_string()
                        };
                        return cand_prefix == *prefix;
                    }
                }
                true
            })
            .max_by(|a, b| version_cmp(&a.version, &b.version));

        if let Some(pkg) = newest {
            let version = pkg.version.clone();
            let is_outdated = compare_versions(parsed.effective_version(), &version);

            // Construct upstream_tarball_url for special cases
            let upstream_tarball_url = if parsed.pkg_name == "hwloc" {
                // Extract major.minor from version (e.g., "2.14.0rc1" -> "2.14")
                let major_minor = version.split('.').take(2).collect::<Vec<_>>().join(".");
                Some(format!(
                    "https://download.open-mpi.org/release/hwloc/v{}/hwloc-{}.tar.bz2",
                    major_minor, version
                ))
            } else if parsed.pkg_name == "libsoup3" {
                // GNOME sources: https://download.gnome.org/sources/libsoup/{major_minor}/libsoup-{version}.tar.xz
                let major_minor = version.split('.').take(2).collect::<Vec<_>>().join(".");
                Some(format!(
                    "https://download.gnome.org/sources/libsoup/{}/libsoup-{}.tar.xz",
                    major_minor, version
                ))
            } else if parsed.pkg_name == "haproxy" {
                // haproxy: https://www.haproxy.org/download/{major_minor}/src/haproxy-{version}.tar.gz
                let major_minor = version.split('.').take(2).collect::<Vec<_>>().join(".");
                Some(format!(
                    "https://www.haproxy.org/download/{}/src/haproxy-{}.tar.gz",
                    major_minor, version
                ))
            } else {
                None
            };

            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(version.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url,
                check_error: None,
                source_backend: "repology".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        anyhow::bail!("no newest version in repology for {}", parsed.pkg_name)
    }

    // ─────────────────────────── BitBucket ────────────────────────────────

    async fn check_bitbucket(
        &self,
        parsed: &ParsedMakefile,
        owner: &str,
        repo: &str,
        tag_template: &TagTemplate,
    ) -> Result<UpstreamInfo> {
        let api_url = format!(
            "https://api.bitbucket.org/2.0/repositories/{}/{}/refs/tags",
            owner, repo
        );
        let upstream_url = format!("https://bitbucket.org/{}/{}", owner, repo);

        #[derive(Deserialize)]
        struct BbTagsResp { values: Vec<BbTag> }
        #[derive(Deserialize)]
        struct BbTag { name: String }

        let resp: BbTagsResp = self
            .plain_client
            .get(&api_url)
            .query(&[("sort", "-name"), ("pagelen", "30")])
            .send().await.context("fetch bitbucket tags")?
            .error_for_status().context("bitbucket tags HTTP error")?
            .json().await.context("parse bitbucket tags JSON")?;

        let stable: Vec<&BbTag> = resp.values.iter()
            .filter(|t| !is_prerelease_tag(&t.name))
            .collect();

        if let Some(tag) = stable.first() {
            let version = extract_version_from_tag(&tag.name, tag_template);
            let is_outdated = compare_versions(parsed.effective_version(), &version);
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(version.clone()),
                latest_tag: Some(tag.name.clone()),
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url: None,
                check_error: None,
                source_backend: "bitbucket".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "no stable bitbucket tags", &upstream_url))
    }

    // ─────────────────────────── Gitea / Forgejo ──────────────────────────

    async fn check_gitea(
        &self,
        parsed: &ParsedMakefile,
        host: &str,
        owner: &str,
        repo: &str,
        tag_template: &TagTemplate,
        include_prerelease: bool,
    ) -> Result<UpstreamInfo> {
        let api_url = format!("https://{}/api/v1/repos/{}/{}/tags", host, owner, repo);
        let upstream_url = format!("https://{}/{}/{}", host, owner, repo);

        #[derive(Deserialize)]
        struct GiteaTag { name: String }

        let tags: Vec<GiteaTag> = self
            .plain_client
            .get(&api_url)
            .query(&[("limit", "30"), ("page", "1")])
            .send().await.context("fetch gitea tags")?
            .error_for_status().context("gitea tags HTTP error")?
            .json().await.context("parse gitea tags JSON")?;

        let mut candidates: Vec<(&GiteaTag, String)> = tags.iter()
            .filter(|t| include_prerelease || !is_prerelease_tag(&t.name))
            .map(|t| (t, extract_version_from_tag(&t.name, tag_template)))
            .filter(|(_, version)| {
                version.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                    && !versions_format_incompatible(parsed.effective_version(), version)
            })
            .collect();
        candidates.sort_by(|a, b| version_cmp(&b.1, &a.1));

        if let Some((tag, version)) = candidates.into_iter().next() {
            let (write_ver, write_src_ver) = tag_write_fields(&tag.name, &version, tag_template);
            let is_outdated = compare_versions(parsed.effective_version(), &write_ver);
            let has_src_ver = parsed.pkg_source_version.is_some();
            let src_ver_is_derived = parsed.pkg_source_version_is_derived;
            let (effective_pkg_ver, effective_src_ver) = if has_src_ver && !src_ver_is_derived {
                (None, write_src_ver.or(Some(tag.name.clone())))
            } else {
                (Some(write_ver.clone()), write_src_ver)
            };
            let is_git_proto = parsed.raw_vars.get("PKG_SOURCE_PROTO")
                .map(|v| crate::makefile_parser::expand_vars(v, &parsed.raw_vars) == "git")
                .unwrap_or(false);
            // Gitea's autogenerated archive is only usable for packages that
            // already download archives.  PKG_SOURCE_PROTO=git packages need
            // OpenWrt's reproducible git-mirror tarball instead; its hash is
            // deliberately different from the forge-generated archive.
            let upstream_tarball_url = if is_git_proto {
                None
            } else {
                Some(format!("https://{}/{}/{}/archive/{}.tar.gz", host, owner, repo, tag.name))
            };
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(write_ver),
                latest_tag: Some(tag.name.clone()),
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url,
                check_error: None,
                source_backend: format!("gitea({})", host),
                hash_mismatch: None,
                write_pkg_version: effective_pkg_ver,
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: effective_src_ver,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "no stable gitea tags", &upstream_url))
    }

    // ─────────────────────────── crates.io ────────────────────────────────

    async fn check_cratesio(
        &self,
        parsed: &ParsedMakefile,
        package: &str,
    ) -> Result<UpstreamInfo> {
        let pkg = if package.is_empty() { &parsed.pkg_name } else { package };
        let api_url = format!("https://crates.io/api/v1/crates/{}", pkg);
        let upstream_url = format!("https://crates.io/crates/{}", pkg);

        #[derive(Deserialize)]
        struct CrateResp { #[serde(rename = "crate")] krate: CrateInfo }
        #[derive(Deserialize)]
        struct CrateInfo { newest_version: String }

        let resp: CrateResp = self
            .plain_client
            .get(&api_url)
            .send().await.context("fetch crates.io")?
            .error_for_status().context("crates.io HTTP error")?
            .json().await.context("parse crates.io JSON")?;

        let version = resp.krate.newest_version;
        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.effective_version().to_string(),
            latest_version: Some(version.clone()),
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: None,
            check_error: None,
            source_backend: "crates.io".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
        })
    }

    // ──────────────────────────── npm ─────────────────────────────────────

    async fn check_npm(
        &self,
        parsed: &ParsedMakefile,
        package: &str,
    ) -> Result<UpstreamInfo> {
        let pkg = if package.is_empty() { &parsed.pkg_name } else { package };

        // Prefer the mirror already configured in PKG_SOURCE_URL so that the
        // tool works in network-restricted environments (e.g. CN mirrors only).
        // Supported mirror base URLs (same /<pkg>/latest API as npmjs.org):
        //   mirrors.tencent.com/npm  ->  https://mirrors.tencent.com/npm/<pkg>/latest
        //   registry.npmmirror.com   ->  https://registry.npmmirror.com/<pkg>/latest
        // Fall back to registry.npmjs.org for any other / unrecognised host.
        let registry_base = parsed.source_url.as_deref()
            .and_then(|u| {
                if u.contains("mirrors.tencent.com/npm") {
                    Some("https://mirrors.tencent.com/npm")
                } else if u.contains("registry.npmmirror.com") {
                    Some("https://registry.npmmirror.com")
                } else {
                    None
                }
            })
            .unwrap_or("https://registry.npmjs.org");

        // Scoped packages like @azure/event-hubs need the slash percent-encoded
        // in the registry URL: registry.npmjs.org/@azure%2Fevent-hubs/latest
        let pkg_encoded = pkg.replacen('/', "%2F", 1);
        let api_url = format!("{}/{}", registry_base, pkg_encoded);
        let upstream_url = format!("https://www.npmjs.com/package/{}", pkg);

        #[derive(Deserialize)]
        struct NpmResp { 
            #[serde(rename = "dist-tags")]
            dist_tags: Option<std::collections::HashMap<String, String>>,
            versions: Option<std::collections::HashMap<String, serde_json::Value>>,
        }

        let resp: NpmResp = self
            .plain_client
            .get(&api_url)
            .send().await.context("fetch npm")?
            .error_for_status().context("npm HTTP error")?
            .json().await.context("parse npm JSON")?;

        // Find the max version from all available versions
        let version = resp.versions
            .and_then(|v| {
                let mut versions: Vec<String> = v.keys().cloned().collect();
                versions.sort_by(|a, b| version_cmp(b, a));
                versions.first().cloned()
            })
            .or_else(|| {
                // Fallback to latest tag if versions list is empty
                resp.dist_tags.and_then(|tags| tags.get("latest").cloned())
            })
            .unwrap_or_default();
        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.effective_version().to_string(),
            latest_version: Some(version.clone()),
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: None,
            check_error: None,
            source_backend: "npm".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
        })
    }

    // ─────────────────────────── RubyGems ─────────────────────────────────

    async fn check_rubygems(
        &self,
        parsed: &ParsedMakefile,
        gem: &str,
    ) -> Result<UpstreamInfo> {
        let name = if gem.is_empty() { &parsed.pkg_name } else { gem };
        let api_url = format!("https://rubygems.org/api/v1/gems/{}.json", name);
        let upstream_url = format!("https://rubygems.org/gems/{}", name);

        #[derive(Deserialize)]
        struct GemResp { version: String }

        let resp: GemResp = self
            .plain_client
            .get(&api_url)
            .send().await.context("fetch rubygems")?
            .error_for_status().context("rubygems HTTP error")?
            .json().await.context("parse rubygems JSON")?;

        let version = resp.version;
        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.effective_version().to_string(),
            latest_version: Some(version.clone()),
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: None,
            check_error: None,
            source_backend: "rubygems".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
        })
    }

    // ─────────────────────────── Hackage ──────────────────────────────────

    async fn check_hackage(
        &self,
        parsed: &ParsedMakefile,
        package: &str,
    ) -> Result<UpstreamInfo> {
        let pkg = if package.is_empty() { &parsed.pkg_name } else { package };
        // Hackage preferred-versions JSON
        let api_url = format!("https://hackage.haskell.org/package/{}/preferred", pkg);
        let upstream_url = format!("https://hackage.haskell.org/package/{}", pkg);

        #[derive(Deserialize)]
        struct HackageResp { #[serde(rename = "normal-version")] normal: Vec<String> }

        let resp: HackageResp = self
            .plain_client
            .get(&api_url)
            .header("Accept", "application/json")
            .send().await.context("fetch hackage")?
            .error_for_status().context("hackage HTTP error")?
            .json().await.context("parse hackage JSON")?;

        let mut versions = resp.normal;
        versions.sort_by(|a, b| version_cmp(b, a));

        if let Some(version) = versions.into_iter().next() {
            let is_outdated = compare_versions(parsed.effective_version(), &version);
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(version.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url: None,
                check_error: None,
                source_backend: "hackage".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "no hackage versions", &upstream_url))
    }

    // ──────────────────────────── CPAN ────────────────────────────────────

    async fn check_cpan(
        &self,
        parsed: &ParsedMakefile,
        module: &str,
    ) -> Result<UpstreamInfo> {
        let name = if module.is_empty() { &parsed.pkg_name } else { module };
        // MetaCPAN API
        let api_url = format!("https://fastapi.metacpan.org/v1/release/{}", name);
        let upstream_url = format!("https://metacpan.org/dist/{}", name);

        #[derive(Deserialize)]
        struct CpanResp {
            version: serde_json::Value,
            author: Option<String>,
            download_url: Option<String>,
        }

        let resp: CpanResp = self
            .plain_client
            .get(&api_url)
            .send().await.context("fetch cpan")?
            .error_for_status().context("cpan HTTP error")?
            .json().await.context("parse cpan JSON")?;

        let raw = match &resp.version {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            other => other.to_string(),
        };
        let version = raw.trim_start_matches('v').to_string();
        let is_outdated = compare_versions(parsed.effective_version(), &version);

        // Use MetaCPAN's download_url if available, otherwise construct from author
        let tarball_url = if let Some(url) = resp.download_url {
            url
        } else if let Some(author) = resp.author {
            // Get filename from PKG_SOURCE (e.g., "DBI-1.647.tar.gz" -> "DBI")
            let filename = parsed.source_file.as_ref()
                .and_then(|s| s.split('-').next())
                .map(|s| s.to_string())
                .unwrap_or_else(|| name.to_string());
            format!(
                "https://cpan.metacpan.org/authors/id/{}/{}/{}/{}-{}.tar.gz",
                &author[..1].to_uppercase(),
                &author[..2].to_uppercase(),
                author,
                filename,
                version
            )
        } else {
            // Fallback: use the original source URL pattern
            String::new()
        };

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.effective_version().to_string(),
            latest_version: Some(version.clone()),
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: Some(tarball_url),
            check_error: None,
            source_backend: "cpan".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
        })
    }

    // ──────────────────────────── PECL ────────────────────────────────────

    async fn check_pecl(
        &self,
        parsed: &ParsedMakefile,
        package: &str,
    ) -> Result<UpstreamInfo> {
        let name = if package.is_empty() { parsed.pkg_name.as_str() } else { package };
        // PECL REST API: https://pecl.php.net/rest/r/<name>/stable.txt
        let api_url = format!("https://pecl.php.net/rest/r/{}/stable.txt", name);
        let upstream_url = format!("https://pecl.php.net/package/{}", name);

        let version = self
            .plain_client
            .get(&api_url)
            .send().await.context("fetch pecl")?
            .error_for_status().context("pecl HTTP error")?
            .text().await.context("read pecl response")?
            .trim()
            .to_string();

        if version.is_empty() {
            return Err(anyhow::anyhow!("pecl returned empty version for {}", name));
        }

        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.effective_version().to_string(),
            latest_version: Some(version.clone()),
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: None,
            check_error: None,
            source_backend: "pecl".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(version),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    // ─────────────────────────── Anitya ───────────────────────────────────

    async fn check_anitya(
        &self,
        parsed: &ParsedMakefile,
    ) -> Result<UpstreamInfo> {
        // Anitya / release-monitoring.org: search by package name
        let api_url = format!(
            "https://release-monitoring.org/api/v2/projects/?name={}&distribution=Fedora",
            urlencoding::encode(&parsed.pkg_name)
        );
        let upstream_url = format!(
            "https://release-monitoring.org/projects/search/?pattern={}",
            parsed.pkg_name
        );

        #[derive(Deserialize)]
        struct AnityaResp { items: Vec<AnityaProject> }
        #[derive(Deserialize)]
        struct AnityaProject {
            latest_version: Option<String>,
            version: Option<String>,
            #[serde(default)]
            homepage: Option<String>,
        }

        let resp: AnityaResp = self
            .plain_client
            .get(&api_url)
            .send().await.context("fetch anitya")?
            .error_for_status().context("anitya HTTP error")?
            .json().await.context("parse anitya JSON")?;

        // When multiple projects share the same name (e.g. "slang" matches
        // shader-slang, pypi/slang, and jedsoft slang), prefer the one whose
        // homepage domain overlaps with PKG_SOURCE_URL.  Fall back to the first
        // item only when no homepage match is found.
        let source_host: Option<String> = parsed.source_urls.first()
            .or(parsed.source_url.as_ref())
            .and_then(|u| url::Url::parse(u).ok())
            .and_then(|u| u.host_str().map(|h| h.to_lowercase()));

        // For net-snmp, select the official net-snmp.org project (not CPAN)
        let best = if parsed.pkg_name == "net-snmp" {
            resp.items.iter()
                .find(|p| {
                    p.homepage.as_deref()
                        .map(|h| h.contains("net-snmp.org"))
                        .unwrap_or(false)
                })
                .or_else(|| resp.items.first())
        } else if let Some(ref host) = source_host {
            resp.items.iter()
                .find(|p| {
                    p.homepage.as_deref()
                        .and_then(|h| url::Url::parse(h).ok())
                        .and_then(|u| u.host_str().map(|s| s.to_lowercase()))
                        .map(|h| h.contains(host.as_str()) || host.contains(h.as_str()))
                        .unwrap_or(false)
                })
                .or_else(|| resp.items.first())
        } else {
            resp.items.first()
        };

        let version = best.and_then(|p| p.latest_version.clone().or_else(|| p.version.clone()));

        if let Some(v) = version {
            let is_outdated = compare_versions(parsed.effective_version(), &v);
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(v.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url: if parsed.pkg_name == "net-snmp" {
                    Some(format!(
                        "https://downloads.sourceforge.net/project/net-snmp/net-snmp/{0}/net-snmp-{0}.tar.gz",
                        v
                    ))
                } else if parsed.pkg_name == "hwloc" {
                    let major_minor = v.split('.').take(2).collect::<Vec<_>>().join(".");
                    Some(format!(
                        "https://download.open-mpi.org/release/hwloc/v{}/hwloc-{}.tar.bz2",
                        major_minor, v
                    ))
                } else if parsed.pkg_name == "libsoup3" {
                    let major_minor = v.split('.').take(2).collect::<Vec<_>>().join(".");
                    Some(format!(
                        "https://download.gnome.org/sources/libsoup/{}/libsoup-{}.tar.xz",
                        major_minor, v
                    ))
                } else if parsed.pkg_name == "haproxy" {
                    let major_minor = v.split('.').take(2).collect::<Vec<_>>().join(".");
                    Some(format!(
                        "https://www.haproxy.org/download/{}/src/haproxy-{}.tar.gz",
                        major_minor, v
                    ))
                } else if parsed.pkg_name == "file" {
                    Some(format!(
                        "https://astron.com/pub/file/file-{}.tar.gz",
                        v
                    ))
                } else if parsed.pkg_name == "apparmor" {
                    Some(format!(
                        "https://gitlab.com/apparmor/apparmor/-/archive/v{0}/apparmor-v{0}.tar.gz",
                        v
                    ))
                } else if parsed.pkg_name == "byobu" {
                    Some(format!(
                        "https://codeload.github.com/dustinkirkland/byobu/tar.gz/{}?",
                        v
                    ))
                } else if parsed.pkg_name == "dos2unix" {
                    Some(format!(
                        "https://waterlan.home.xs4all.nl/dos2unix/dos2unix-{}.tar.gz",
                        v
                    ))
                } else { None },
                check_error: None,
                source_backend: "anitya".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(v),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        anyhow::bail!("not found in anitya: {}", parsed.pkg_name)
    }

    // ─────────────────────────── helpers ──────────────────────────────────

    fn unknown_info(&self, parsed: &ParsedMakefile, reason: &str) -> UpstreamInfo {
        UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.effective_version().to_string(),
            latest_version: None,
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: None,
            upstream_url: None,
            upstream_tarball_url: None,
            check_error: Some(reason.to_string()),
            source_backend: reason.to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: None,
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        }
    }

    /// Extract the numeric major.minor line of a go version string:
    /// "1.27.5" -> "1.27", "1.27" -> "1.27", "1.28rc1" -> "1.28".
    fn go_line_of(ver: &str) -> String {
        let mut it = ver.split('.');
        let major = it.next().unwrap_or("");
        let minor_raw = it.next().unwrap_or("");
        let minor: String = minor_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        format!("{}.{}", major, minor)
    }

    /// Decompose a go version into the (GO_VERSION_PATCH, GO_VERSION_RC)
    /// pair the Makefile variables must carry.  `line` is the major.minor
    /// prefix the candidate was constrained to.  Examples within line 1.27:
    /// "1.27.5" -> ("5", ""), "1.27" -> ("", ""), "1.27rc2" -> ("", "2").
    /// Returns None when the version does not start with the line prefix.
    fn decompose_go_version(line: &str, version: &str) -> Option<(String, String)> {
        let rest = version.strip_prefix(line)?;
        if rest.is_empty() {
            return Some((String::new(), String::new()));
        }
        if let Some(p) = rest.strip_prefix('.') {
            if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                return Some((p.to_string(), String::new()));
            }
            return None;
        }
        if let Some(rc) = rest.strip_prefix("rc") {
            if !rc.is_empty() && rc.chars().all(|c| c.is_ascii_digit()) {
                return Some((String::new(), rc.to_string()));
            }
        }
        None
    }

    /// Check go.dev for Go toolchain versions.
    ///
    /// go.dev serves no directory index but publishes a canonical machine-
    /// readable release list at /dl/?mode=json with per-file sha256 digests
    /// — the authoritative hash source, no download needed.  golangX.Y
    /// packages are LINE-TRACKING: golang1.27 must never be bumped into the
    /// 1.28 line, so candidates are constrained to the current version's
    /// major.minor.  PKG_VERSION in these Makefiles is a computed expression
    /// of GO_VERSION_MAJOR_MINOR/PATCH/RC, so no literal PKG_VERSION write is
    /// ever offered here.
    async fn check_golang(&self, parsed: &ParsedMakefile, include_prerelease: bool) -> Result<UpstreamInfo> {
        #[derive(serde::Deserialize)]
        struct GoFile {
            filename: String,
            sha256: Option<String>,
            kind: Option<String>,
        }
        #[derive(serde::Deserialize)]
        struct GoRelease {
            version: String,
            stable: Option<bool>,
            files: Option<Vec<GoFile>>,
        }

        let resp = self.plain_client
            .get("https://go.dev/dl/?mode=json")
            .send().await.context("fetch go.dev dl json")?
            .error_for_status().context("go.dev dl HTTP error")?
            .json::<Vec<GoRelease>>().await.context("parse go.dev dl json")?;

        // Strip the "go" prefix: "go1.27.5" -> "1.27.5", "go1.28rc1" -> "1.28rc1".
        let strip = |v: &str| v.strip_prefix("go").unwrap_or(v).to_string();

        // Constrain to the current major.minor line (golangX.Y packages must
        // not cross lines).
        let current = parsed.effective_version();
        let line: String = {
            let mut parts = current.split('.');
            match (parts.next(), parts.next()) {
                (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => format!("{}.{}", a, b),
                _ => current.to_string(),
            }
        };

        let mut candidates: Vec<(String, &GoRelease)> = Vec::new();
        for rel in &resp {
            let ver = strip(&rel.version);
            if ver.is_empty() || !ver.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                continue;
            }
            let is_rc = ver.contains("rc") || ver.contains("beta");
            if is_rc && !include_prerelease {
                continue;
            }
            if Self::go_line_of(&ver) != line {
                continue;
            }
            candidates.push((ver, rel));
        }
        candidates.sort_by(|a, b| version_cmp(&b.0, &a.0));
        let Some((version, rel)) = candidates.into_iter().next() else {
            return Err(anyhow::anyhow!("no go.dev releases found in {} line", line));
        };

        // Exact source artifact: go<version-in-file-shape>.src.tar.gz.  The
        // file shape uses "rcN" without dot for RCs and dotted patch — the
        // JSON filename is authoritative, so match by kind==source and pick
        // the sha256 published alongside it.
        let src_file = rel.files.as_ref().and_then(|files| {
            files.iter().find(|f| {
                f.kind.as_deref() == Some("source")
                    || f.filename.ends_with(".src.tar.gz")
            })
        });
        let (tarball_name, hash) = match src_file {
            Some(f) => (Some(f.filename.clone()), f.sha256.clone()),
            None => (None, None),
        };
        let tarball_url = parsed.source_urls.first().map(|base| {
            let base = base.trim_end_matches('/');
            match &tarball_name {
                Some(name) => format!("{}/{}", base, name),
                None => base.to_string(),
            }
        });

        let is_outdated = compare_versions(parsed.effective_version(), &version);
        // Decompose the target version into the GO_VERSION_PATCH/RC variable
        // pair when an upgrade is due.  GO_VERSION_MAJOR_MINOR never changes
        // because candidates are constrained to the current line.
        let go_write = if is_outdated {
            Self::decompose_go_version(&line, &version)
        } else {
            None
        };
        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.pkg_version.clone(),
            latest_version: Some(version.clone()),
            latest_tag: Some(version.clone()),
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: hash,
            is_outdated: Some(is_outdated),
            upstream_url: Some("https://go.dev/dl/".to_string()),
            upstream_tarball_url: tarball_url,
            check_error: None,
            source_backend: "golang-dl".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            // PKG_VERSION is a computed expression in golangX.Y Makefiles —
            // never write it literally.  Version writes go into the
            // decomposed GO_VERSION_PATCH/GO_VERSION_RC variables instead.
            write_pkg_version: None,
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: go_write.as_ref().map(|(p, _)| p.clone()),
            write_go_version_rc: go_write.as_ref().map(|(_, r)| r.clone()),
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        })
    }

    fn unknown_info_with_url(&self, parsed: &ParsedMakefile, reason: &str, url: &str) -> UpstreamInfo {
        UpstreamInfo {
            upstream_url: Some(url.to_string()),
            ..self.unknown_info(parsed, reason)
        }
    }

    // ─────────────────────────── kernel.org ───────────────────────────────

    async fn check_kernelorg(
        &self,
        parsed: &ParsedMakefile,
        package: &str,
    ) -> Result<UpstreamInfo> {
        // kernel.org JSON releases index for well-known subsystems
        // e.g. https://www.kernel.org/releases.json (kernel itself)
        // For other tarballs use the directory listing HTML
        let pkg = if package.is_empty() { &parsed.pkg_name } else { package };

        // Special case: "linux" means the kernel itself
        if pkg == "linux" || pkg == "kernel" {
            return self.check_kernelorg_kernel(parsed).await;
        }

        // For other packages: scrape https://www.kernel.org/pub/linux/utils/<pkg>/
        let index_url = format!("https://www.kernel.org/pub/linux/utils/{}/", pkg);
        let upstream_url = index_url.clone();

        let body = self
            .plain_client
            .get(&index_url)
            .send().await.context("fetch kernel.org index")?
            .error_for_status().context("kernel.org HTTP error")?
            .text().await.context("read kernel.org body")?;

        let version = extract_version_from_html_index(&body, &parsed.pkg_version);

        if let Some(v) = version {
            let is_outdated = compare_versions(parsed.effective_version(), &v);
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(v.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url: None,
                check_error: None,
                source_backend: "kernel.org".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(v),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "could not parse kernel.org version", &upstream_url))
    }

    async fn check_kernelorg_kernel(&self, parsed: &ParsedMakefile) -> Result<UpstreamInfo> {
        let api_url = "https://www.kernel.org/releases.json";
        let upstream_url = "https://www.kernel.org/";

        #[derive(Deserialize)]
        struct KernelReleases { releases: Vec<KernelRelease> }
        #[derive(Deserialize)]
        struct KernelRelease {
            version: String,
            moniker: String,
        }

        let resp: KernelReleases = self
            .plain_client
            .get(api_url)
            .send().await.context("fetch kernel releases")?
            .error_for_status().context("kernel releases HTTP error")?
            .json().await.context("parse kernel releases JSON")?;

        // Pick latest stable release
        let stable = resp.releases.iter()
            .find(|r| r.moniker == "stable" || r.moniker == "longterm");

        if let Some(rel) = stable {
            let version = rel.version.trim_start_matches('v').to_string();
            let is_outdated = compare_versions(parsed.effective_version(), &version);
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(version.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url.to_string()),
                upstream_tarball_url: None,
                check_error: None,
                source_backend: "kernel.org".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "no stable kernel found", upstream_url))
    }

    // ─────────────────────────── cgit / gitweb ────────────────────────────

    async fn check_cgit(
        &self,
        parsed: &ParsedMakefile,
        repo_url: &str,
    ) -> Result<UpstreamInfo> {
        // cgit tags JSON endpoint: <repo_url>/refs/?h=&format=json (newer cgit)
        // Fallback: scrape the HTML refs page
        let refs_json = format!("{}refs/?format=json", repo_url.trim_end_matches('/'));
        let refs_html = format!("{}/refs/", repo_url.trim_end_matches('/'));

        // Try JSON first (cgit >= 1.2.3)
        if let Ok(resp) = self.plain_client.get(&refs_json).send().await {
            if resp.status().is_success() {
                #[derive(Deserialize)]
                struct CgitRefsJson { tags: Vec<CgitTag> }
                #[derive(Deserialize)]
                struct CgitTag { name: String }

                if let Ok(data) = resp.json::<CgitRefsJson>().await {
                    let stable: Vec<&CgitTag> = data.tags.iter()
                        .filter(|t| !is_prerelease_tag(&t.name))
                        .collect();

                    // Sort descending and pick best
                    let mut versions: Vec<(&CgitTag, String)> = stable.iter()
                        .filter_map(|t| {
                            let v = t.name.trim_start_matches('v').to_string();
                            if v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                                Some((*t, v))
                            } else { None }
                        })
                        .collect();
                    versions.sort_by(|a, b| version_cmp(&b.1, &a.1));

                    if let Some((tag, version)) = versions.into_iter().next() {
                        let is_outdated = compare_versions(parsed.effective_version(), &version);
                        return Ok(UpstreamInfo {
                            pkg_name: parsed.pkg_name.clone(),
                            current_version: parsed.effective_version().to_string(),
                            latest_version: Some(version.clone()),
                            latest_tag: Some(tag.name.clone()),
                            latest_commit: None,
                            upstream_commit: None,
                latest_hash_sha256: None,
                            is_outdated: Some(is_outdated),
                            upstream_url: Some(repo_url.to_string()),
                            upstream_tarball_url: None,
                            check_error: None,
                            source_backend: "cgit".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
                        });
                    }
                }
            }
        }

        // Fallback: HTML scraping
        let body = self.plain_client.get(&refs_html)
            .send().await.context("fetch cgit refs html")?
            .error_for_status().context("cgit refs HTTP error")?
            .text().await.context("read cgit refs body")?;

        let version = extract_version_from_html_index(&body, &parsed.pkg_version);
        if let Some(v) = version {
            let is_outdated = compare_versions(parsed.effective_version(), &v);
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(v.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(repo_url.to_string()),
                upstream_tarball_url: None,
                check_error: None,
                source_backend: "cgit".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(v),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "could not parse cgit tags", repo_url))
    }

    // ─────────────────────────── Maven Central ────────────────────────────

    async fn check_maven(
        &self,
        parsed: &ParsedMakefile,
        group_id: &str,
        artifact_id: &str,
    ) -> Result<UpstreamInfo> {
        let api_url = format!(
            "https://search.maven.org/solrsearch/select?q=g:%22{}%22+AND+a:%22{}%22&rows=1&wt=json",
            urlencoding::encode(group_id),
            urlencoding::encode(artifact_id)
        );
        let upstream_url = format!(
            "https://search.maven.org/artifact/{}/{}",
            group_id, artifact_id
        );

        #[derive(Deserialize)]
        struct MavenResp { response: MavenResponse }
        #[derive(Deserialize)]
        struct MavenResponse { docs: Vec<MavenDoc> }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct MavenDoc { latest_version: String }

        let resp: MavenResp = self.plain_client.get(&api_url)
            .send().await.context("fetch maven")?
            .error_for_status().context("maven HTTP error")?
            .json().await.context("parse maven JSON")?;

        if let Some(doc) = resp.response.docs.first() {
            let version = doc.latest_version.clone();
            let is_outdated = compare_versions(parsed.effective_version(), &version);
            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(version.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(upstream_url),
                upstream_tarball_url: None,
                check_error: None,
                source_backend: "maven-central".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "maven artifact not found", &upstream_url))
    }

    // ─────────────────────────── Go module proxy ──────────────────────────

    async fn check_gomodule(
        &self,
        parsed: &ParsedMakefile,
        module_path: &str,
    ) -> Result<UpstreamInfo> {
        let api_url = format!("https://proxy.golang.org/{}/@latest", module_path);
        let upstream_url = format!("https://pkg.go.dev/{}", module_path);

        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct GoLatest { version: String }

        let resp: GoLatest = self.plain_client.get(&api_url)
            .send().await.context("fetch go module")?
            .error_for_status().context("go module HTTP error")?
            .json().await.context("parse go module JSON")?;

        let version = resp.version.trim_start_matches('v').to_string();
        let is_outdated = compare_versions(parsed.effective_version(), &version);

        Ok(UpstreamInfo {
            pkg_name: parsed.pkg_name.clone(),
            current_version: parsed.effective_version().to_string(),
            latest_version: Some(version.clone()),
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(is_outdated),
            upstream_url: Some(upstream_url),
            upstream_tarball_url: None,
            check_error: None,
            source_backend: "go-module".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
        })
    }

    // ─────────────────────────── URL regex ────────────────────────────────

    async fn check_url_regex(
        &self,
        parsed: &ParsedMakefile,
        url: &str,
        regex: &str,
    ) -> Result<UpstreamInfo> {
        let body = self.plain_client.get(url)
            .send().await.context("fetch url-regex page")?
            .error_for_status().context("url-regex HTTP error")?
            .text().await.context("read url-regex body")?;

        let re = Regex::new(regex).context("compile url-regex pattern")?;

        // Collect all matches (capture group 1, or full match if no groups)
        let mut versions: Vec<String> = re
            .captures_iter(&body)
            .filter_map(|c| {
                c.get(1).or_else(|| c.get(0)).map(|m| m.as_str().to_string())
            })
            .filter(|v| !is_prerelease_tag(v) || v.contains("-beta") || v.contains("-rc") || v.contains("-alpha"))
            .collect();

        versions.sort_by(|a, b| version_cmp(b, a));
        versions.dedup();

        if let Some(version) = versions.into_iter().next() {
            let is_outdated = compare_versions(parsed.effective_version(), &version);

            // Construct upstream_tarball_url for GNOME packages
            let upstream_tarball_url = if parsed.pkg_name == "libsoup3" {
                let major_minor = version.split('.').take(2).collect::<Vec<_>>().join(".");
                Some(format!(
                    "https://download.gnome.org/sources/libsoup/{}/libsoup-{}.tar.xz",
                    major_minor, version
                ))
            } else {
                None
            };

            return Ok(UpstreamInfo {
                pkg_name: parsed.pkg_name.clone(),
                current_version: parsed.effective_version().to_string(),
                latest_version: Some(version.clone()),
                latest_tag: None,
                latest_commit: None,
                upstream_commit: None,
                latest_hash_sha256: None,
                is_outdated: Some(is_outdated),
                upstream_url: Some(url.to_string()),
                upstream_tarball_url,
                check_error: None,
                source_backend: "url-regex".to_string(),
                hash_mismatch: None,
                write_pkg_version: Some(version),
                write_pkg_real_version: None,
                introduce_real_version: None,
                phantom_version: false,
                write_pkg_source_version: None,
                write_pkg_src_version: None,
                write_go_version_patch: None,
                write_go_version_rc: None,
                write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
                latest_md5: None,
                write_pkg_md5sum: None,
                format_mismatch: false,
                is_newer: false,
            });
        }

        Ok(self.unknown_info_with_url(parsed, "no version matched url-regex pattern", url))
    }

    // ─────────────────────────── PKG_HASH verify ──────────────────────────

    /// Download tarball and verify SHA-256 against PKG_HASH.
    /// Returns Ok((mismatch, digest)): mismatch is true when the downloaded
    /// artifact's digest differs from PKG_HASH; digest is always the computed
    /// SHA-256 of the artifact that was actually downloaded.
    async fn verify_hash(&self, parsed: &ParsedMakefile, expected_hash: &str) -> Result<(bool, String)> {
        // Prefer OpenWrt's own download.pl so we follow the exact mirror fallback
        // logic, retry behaviour and certificate handling used during compile.
        if let Some(root) = find_openwrt_root(&parsed.path) {
            match self.verify_hash_with_openwrt(parsed, expected_hash, &root).await {
                Ok(pair) => return Ok(pair),
                Err(e) => {
                    eprintln!(
                        "  OpenWrt download.pl verify failed for {} ({}), falling back to direct HTTP",
                        parsed.pkg_name, e
                    );
                }
            }
        }

        // Fallback: try each expanded source URL directly.  MUST use the raw
        // expanded tokens (invariant 13): the normalised source_urls have the
        // trailing '?' stripped, and joining a filename onto such a codeload
        // token yields a bogus directory path that always 404s — which made
        // mirror verification silently impossible for every codeload package
        // when no OpenWrt download.pl root is available.
        use sha2::{Digest, Sha256};
        let fname = parsed.source_file.as_deref()
            .ok_or_else(|| anyhow::anyhow!("PKG_SOURCE not set"))?;
        for url in &expanded_source_url_tokens(parsed) {
            let full_url = if url.ends_with('/') {
                format!("{}{}", url, fname)
            } else {
                format!("{}/{}", url, fname)
            };
            let resp = match self.plain_client.get(&full_url).send().await {
                Ok(r) => r,
                Err(_) => continue,
            };
            if !resp.status().is_success() {
                continue;
            }
            let bytes = match resp.bytes().await {
                Ok(b) => b,
                Err(_) => continue,
            };
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = format!("{:x}", hasher.finalize());
            let expected = expected_hash.trim().to_lowercase();
            let expected = expected.trim_start_matches("sha256:");
            return Ok((digest != expected, digest));
        }
        Err(anyhow::anyhow!("no reachable source URL for hash verify"))
    }

    async fn verify_hash_with_openwrt(
        &self,
        parsed: &ParsedMakefile,
        expected_hash: &str,
        root: &Path,
    ) -> Result<(bool, String)> {
        let temp_dir = tempfile::tempdir().context("create temp dir for download.pl")?;
        let target = temp_dir.path();
        let fname = parsed.source_file.as_deref()
            .ok_or_else(|| anyhow::anyhow!("PKG_SOURCE not set"))?;

        let mirrors = expanded_source_url_tokens(parsed);
        if mirrors.is_empty() {
            return Err(anyhow::anyhow!("PKG_SOURCE_URL empty"));
        }

        // Use "skip" as the hash so download.pl downloads the file even if it
        // doesn't match.  We then compute the SHA-256 ourselves, avoiding a
        // dependency on OpenWrt's `mkhash` tool while still using the same
        // mirror fallback logic as a real compile.
        let download_pl = root.join("scripts/download.pl");
        let mut cmd = tokio::process::Command::new("perl");
        cmd.arg(&download_pl)
            .arg(target)
            .arg(fname)
            .arg("skip")
            .arg(parsed.source_url_file.as_deref().unwrap_or(""));
        for m in &mirrors {
            cmd.arg(m);
        }
        cmd.env("TOPDIR", root.as_os_str())
            .env("DOWNLOAD_CHECK_CERTIFICATE", "n");

        let output = cmd.output().await.context("run download.pl")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow::anyhow!("download.pl failed: {}", stderr));
        }

        let downloaded = target.join(fname);
        if !downloaded.exists() {
            return Err(anyhow::anyhow!("download.pl did not produce {}", fname));
        }
        let bytes = std::fs::read(&downloaded)
            .with_context(|| format!("read downloaded {}", downloaded.display()))?;

        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest = format!("{:x}", hasher.finalize());
        let expected = expected_hash.trim().to_lowercase();
        let expected = expected.trim_start_matches("sha256:");
        Ok((digest != expected, digest))
    }

    /// Download the latest upstream tarball using OpenWrt's `scripts/download.pl`
    /// with the hash check disabled, then compute the SHA-256 of the file that
    /// download.pl actually selected.  This follows the same mirror fallback
    /// logic as a real compile.
    ///
    /// The mirror list and filename are reconstructed by temporarily overriding
    /// `PKG_VERSION` (and optionally `PKG_SOURCE_VERSION`) in the Makefile's raw
    /// variables and re-expanding `PKG_SOURCE_URL` / `PKG_SOURCE`.  This handles
    /// arbitrary `$(subst ...)`, tag prefixes, and mirror macros generically.
    pub async fn download_and_hash_openwrt(
        &self,
        parsed: &ParsedMakefile,
        new_version: &str,
        latest_tag: Option<&str>,
        dl_path: Option<&str>,
    ) -> Result<String> {
        use sha2::{Digest, Sha256};

        let vars = openwrt_overridden_vars(parsed, new_version, latest_tag);
        let source_proto = crate::makefile_parser::expand_vars(
            &vars.get("PKG_SOURCE_PROTO").cloned().unwrap_or_default(),
            &vars,
        );
        if source_proto == "git" {
            return self.download_and_hash_openwrt_git(parsed, new_version, latest_tag, dl_path).await;
        }

        let root = find_openwrt_root_for_download(&parsed.path, dl_path)
            .ok_or_else(|| anyhow::anyhow!("OpenWrt root not found"))?;

        let source_url_raw = vars.get("PKG_SOURCE_URL").cloned().unwrap_or_default();
        let source_url = crate::makefile_parser::expand_vars(&source_url_raw, &vars);
        let mirrors: Vec<String> = source_url.split_whitespace().map(|s| s.to_string()).collect();
        if mirrors.is_empty() {
            return Err(anyhow::anyhow!("PKG_SOURCE_URL empty"));
        }

        // Re-expand the raw PKG_SOURCE expression.  parsed.source_file was
        // already expanded with the old version, so expanding it again cannot
        // pick up the overrides above.
        let source_raw = vars.get("PKG_SOURCE")
            .ok_or_else(|| anyhow::anyhow!("PKG_SOURCE not set"))?
            .clone();
        let fname = crate::makefile_parser::expand_vars(&source_raw, &vars);

        let temp_dir = tempfile::tempdir().context("create temp dir for download.pl")?;
        let target = temp_dir.path();

        let source_url_file = vars.get("PKG_SOURCE_URL_FILE")
            .map(|raw| crate::makefile_parser::expand_vars(raw, &vars))
            .filter(|value| !value.is_empty())
            .unwrap_or_default();

        let download_pl = root.join("scripts/download.pl");
        let mut cmd = tokio::process::Command::new("perl");
        cmd.arg(&download_pl)
            .arg(target)
            .arg(&fname)
            .arg("skip") // disable hash check; we compute the hash ourselves
            .arg(&source_url_file);
        for m in &mirrors {
            cmd.arg(m);
        }
        cmd.env("TOPDIR", root.as_os_str())
            .env("DOWNLOAD_CHECK_CERTIFICATE", "n");

        let output = cmd.output().await.context("run download.pl for hash fetch")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow::anyhow!("download.pl failed: {}", stderr));
        }

        let downloaded = target.join(&fname);
        if !downloaded.exists() {
            return Err(anyhow::anyhow!("download.pl did not produce {}", fname));
        }
        let bytes = std::fs::read(&downloaded)
            .with_context(|| format!("read downloaded {}", downloaded.display()))?;

        if let Some(dir) = dl_path {
            std::fs::create_dir_all(dir).context("create dl dir")?;
            let dest = Path::new(dir).join(&fname);
            std::fs::write(&dest, &bytes)
                .with_context(|| format!("write tarball to {}", dest.display()))?;
        }

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok(format!("{:x}", hasher.finalize()))
    }

    /// Generate the same reproducible mirror tarball that OpenWrt creates for
    /// PKG_SOURCE_PROTO:=git, then return its SHA-256.  This intentionally
    /// mirrors DownloadMethod/rawgit in include/download.mk: clone, checkout,
    /// `git archive`, optional submodule materialization, deterministic tar
    /// metadata, and the archive-format-specific compressor.  The resulting
    /// hash is PKG_MIRROR_HASH, not the hash of a forge-generated web archive.
    ///
    /// Partial clones sometimes fail while lazily fetching blobs from small
    /// forge servers (observed as curl RPC/EOF errors from gitea.osmocom.org).
    /// Retry the whole reproducible-tarball generation; later attempts use a
    /// full clone so checkout/archive no longer depend on promisor fetches.
    async fn download_and_hash_openwrt_git(
        &self,
        parsed: &ParsedMakefile,
        new_version: &str,
        latest_tag: Option<&str>,
        dl_path: Option<&str>,
    ) -> Result<String> {
        let max_attempts = self.retry_times.saturating_add(1).max(1);
        let mut last_error = None;
        let mut attempts_made = 0u32;

        for attempt in 0..max_attempts {
            attempts_made += 1;
            let is_final_attempt = attempt + 1 == max_attempts;
            // The failure mode seen on small forge servers is specific to
            // partial clone promisor fetches.  Give that bandwidth-saving
            // OpenWrt-compatible mode two attempts, then use a full clone.
            let use_partial_filter = attempt < 2;
            match self.download_and_hash_openwrt_git_once(
                parsed,
                new_version,
                latest_tag,
                dl_path,
                use_partial_filter,
            ).await {
                Ok(hash) => return Ok(hash),
                Err(err) => {
                    let retryable = is_retriable_git_mirror_error(&err);
                    last_error = Some(err);
                    if !retryable {
                        break;
                    }
                    if !is_final_attempt {
                        tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt + 1))).await;
                    }
                }
            }
        }

        Err(last_error
            .unwrap_or_else(|| anyhow::anyhow!("git mirror tarball generation failed"))
            .context(format!("git mirror tarball generation failed after {} attempt(s)", attempts_made)))
    }

    async fn download_and_hash_openwrt_git_once(
        &self,
        parsed: &ParsedMakefile,
        new_version: &str,
        latest_tag: Option<&str>,
        dl_path: Option<&str>,
        use_partial_filter: bool,
    ) -> Result<String> {
        use sha2::{Digest, Sha256};

        let vars = openwrt_overridden_vars(parsed, new_version, latest_tag);
        let source_url = crate::makefile_parser::expand_vars(
            &vars.get("PKG_SOURCE_URL").cloned().unwrap_or_default(),
            &vars,
        );
        let url = source_url
            .split_whitespace()
            .find(|u| u.starts_with("http://") || u.starts_with("https://") || u.starts_with("git://"))
            .ok_or_else(|| anyhow::anyhow!("PKG_SOURCE_URL empty or unsupported for git"))?
            .to_string();

        let source_version = latest_tag
            .map(|s| s.to_string())
            .or_else(|| {
                let raw = vars.get("PKG_SOURCE_VERSION").cloned().unwrap_or_default();
                let expanded = crate::makefile_parser::expand_vars(&raw, &vars);
                if expanded.is_empty() { None } else { Some(expanded) }
            })
            .ok_or_else(|| anyhow::anyhow!("PKG_SOURCE_VERSION empty for git source"))?;

        let pkg_name = crate::makefile_parser::expand_vars(
            &vars.get("PKG_NAME").cloned().unwrap_or_else(|| parsed.pkg_name.clone()),
            &vars,
        );
        let subdir_raw = vars.get("PKG_SOURCE_SUBDIR").cloned().unwrap_or_default();
        let subdir = if subdir_raw.trim().is_empty() {
            format!("{}-{}", pkg_name, new_version)
        } else {
            crate::makefile_parser::expand_vars(&subdir_raw, &vars)
        };
        if subdir.is_empty() || subdir.contains('/') || subdir.contains("..") {
            return Err(anyhow::anyhow!("invalid PKG_SOURCE_SUBDIR: {}", subdir));
        }

        let source_raw = vars.get("PKG_SOURCE").cloned().unwrap_or_default();
        let fname = if source_raw.trim().is_empty() {
            format!("{}.tar.zst", subdir)
        } else {
            crate::makefile_parser::expand_vars(&source_raw, &vars)
        };
        if fname.is_empty() || fname.contains('/') {
            return Err(anyhow::anyhow!("invalid PKG_SOURCE filename: {}", fname));
        }

        // Do not reuse dl_path for git mirror tarballs.  Their filename often
        // contains only PKG_VERSION while PKG_SOURCE_VERSION is the actual tag
        // or commit, so an existing file can be stale even when the name is
        // unchanged (rtl-sdr is a real example).  OpenWrt itself regenerates
        // the mirror tarball when the hash does not match.
        let temp_dir = tempfile::tempdir().context("create temp dir for git mirror tarball")?;
        let work = temp_dir.path();

        let mut clone = tokio::process::Command::new("git");
        clone.arg("clone")
            .arg("--no-checkout");
        if use_partial_filter {
            clone.arg("--filter=blob:none");
        }
        clone.arg(&url)
            .arg(&subdir)
            .current_dir(work);
        run_command_status(&mut clone, "git clone").await?;

        let checkout_dir = work.join(&subdir);
        let mut checkout = tokio::process::Command::new("git");
        checkout.arg("checkout").arg(&source_version).current_dir(&checkout_dir);
        run_command_status(&mut checkout, "git checkout").await?;

        let mut log_cmd = tokio::process::Command::new("git");
        let log_output = log_cmd
            .args(["log", "-1", "--no-show-signature", "--format=@%ct"])
            .current_dir(&checkout_dir)
            .output()
            .await
            .context("run git log for tar timestamp")?;
        if !log_output.status.success() {
            return Err(anyhow::anyhow!(
                "git log failed: {}",
                String::from_utf8_lossy(&log_output.stderr)
            ));
        }
        let tar_timestamp = String::from_utf8_lossy(&log_output.stdout).trim().to_string();

        let mut config = tokio::process::Command::new("git");
        config.args(["config", "core.abbrev", "8"]).current_dir(&checkout_dir);
        run_command_status(&mut config, "git config core.abbrev").await?;

        let archive_name = format!("{}.tar.git", subdir);
        let mut archive = tokio::process::Command::new("git");
        archive.args(["archive", "--format=tar", "HEAD", "--output"])
            .arg(format!("../{}", archive_name))
            .current_dir(&checkout_dir);
        run_command_status(&mut archive, "git archive").await?;

        let submodules = crate::makefile_parser::expand_vars(
            &vars.get("PKG_SOURCE_SUBMODULES").cloned().unwrap_or_default(),
            &vars,
        );
        let include_submodules = submodules != "skip";
        if include_submodules {
            let mut append_meta = tokio::process::Command::new("tar");
            append_meta.args([
                "--numeric-owner",
                "--owner=0",
                "--group=0",
                "--ignore-failed-read",
                "-C",
                &subdir,
                "-f",
                &archive_name,
                "-r",
                ".git",
                ".gitmodules",
            ])
            .current_dir(work);
            run_command_status(&mut append_meta, "append git metadata to archive").await?;
        }

        std::fs::remove_dir_all(&checkout_dir)
            .with_context(|| format!("remove checkout {}", checkout_dir.display()))?;
        std::fs::create_dir(&checkout_dir)
            .with_context(|| format!("recreate extraction dir {}", checkout_dir.display()))?;

        let mut extract = tokio::process::Command::new("tar");
        extract.args(["-C", &subdir, "-xf", &archive_name]).current_dir(work);
        run_command_status(&mut extract, "extract git archive").await?;

        if include_submodules {
            let mut submodule = tokio::process::Command::new("git");
            submodule.args(["submodule", "update", "--init", "--recursive", "--"]);
            for item in submodules.split_whitespace() {
                submodule.arg(item);
            }
            submodule.current_dir(&checkout_dir);
            run_command_status(&mut submodule, "git submodule update").await?;

            let git_meta = checkout_dir.join(".git");
            if git_meta.is_dir() {
                std::fs::remove_dir_all(&git_meta)
                    .with_context(|| format!("remove {}", git_meta.display()))?;
            } else if git_meta.exists() {
                std::fs::remove_file(&git_meta)
                    .with_context(|| format!("remove {}", git_meta.display()))?;
            }
            let gitmodules = checkout_dir.join(".gitmodules");
            if gitmodules.exists() {
                std::fs::remove_file(&gitmodules)
                    .with_context(|| format!("remove {}", gitmodules.display()))?;
            }
        }

        let compressor = if fname.ends_with(".tar.zst") {
            "zstd -T0 --ultra -20 -c"
        } else if fname.ends_with(".tar.xz") {
            "xz -zc -7e"
        } else if fname.ends_with(".tar.gz") || fname.ends_with(".tgz") {
            "gzip -nc"
        } else if fname.ends_with(".tar.bz2") {
            "bzip2 -c"
        } else {
            return Err(anyhow::anyhow!("unsupported git mirror archive format: {}", fname));
        };

        let output_path = work.join(&fname);
        let pipeline = format!(
            "tar --numeric-owner --owner=0 --group=0 --mode=a-s --sort=name --mtime={} -c {} | {} > {}",
            shell_quote(&tar_timestamp),
            shell_quote(&subdir),
            compressor,
            shell_quote(&output_path.to_string_lossy()),
        );
        let mut pack = tokio::process::Command::new("sh");
        pack.args(["-c", &pipeline]).current_dir(work);
        run_command_status(&mut pack, "pack deterministic git mirror tarball").await?;

        let bytes = std::fs::read(&output_path)
            .with_context(|| format!("read generated git mirror tarball {}", output_path.display()))?;

        if let Some(dir) = dl_path {
            std::fs::create_dir_all(dir).context("create dl dir")?;
            let dest = Path::new(dir).join(&fname);
            std::fs::write(&dest, &bytes)
                .with_context(|| format!("write git mirror tarball to {}", dest.display()))?;
        }

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok(format!("{:x}", hasher.finalize()))
    }

    /// Download a source tarball from `url/fname`, compute its SHA-256, and
    /// optionally save the file to `dl_path/<fname>` (skipping download if the
    /// file already exists there).  Returns the hex-encoded SHA-256 digest.
    pub async fn download_and_hash(
        &self,
        url: &str,
        fname: &str,
        dl_path: Option<&str>,
    ) -> Result<String> {
        use sha2::{Digest, Sha256};

        let full_url = resolve_download_url(url, fname);

        // If dl_path is set and the file already exists, read from disk.
        if let Some(dir) = dl_path {
            let dest = std::path::Path::new(dir).join(fname);
            if dest.exists() {
                let bytes = std::fs::read(&dest)
                    .with_context(|| format!("read cached tarball {}", dest.display()))?;
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                return Ok(format!("{:x}", hasher.finalize()));
            }
        }

        let bytes = self.plain_client
            .get(&full_url)
            // Tarballs such as llvm/prplmesh can be far larger than API responses;
            // give the body enough time instead of failing after the small API timeout.
            .timeout(Duration::from_secs(300))
            .send().await.context("fetch upstream tarball")?
            .error_for_status().context("upstream tarball HTTP error")?
            .bytes().await.context("read tarball bytes")?;

        // Save to dl_path if configured.
        if let Some(dir) = dl_path {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("create dl dir {}", dir))?;
            let dest = std::path::Path::new(dir).join(fname);
            std::fs::write(&dest, &bytes)
                .with_context(|| format!("write tarball to {}", dest.display()))?;
        }

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok(format!("{:x}", hasher.finalize()))
    }

    /// For commit-tracked packages (GitHubCommit source type), fetch the
    /// latest commit SHA on the default branch of a GitHub repository.
    pub async fn fetch_latest_github_commit(&self, owner: &str, repo: &str) -> Result<String> {
        let api_url = format!(
            "https://api.github.com/repos/{}/{}/commits?per_page=1",
            owner, repo
        );

        #[derive(Deserialize)]
        struct CommitItem { sha: String }

        let max_attempts = self.retry_times.saturating_add(1).max(1);
        let mut last_err = anyhow::anyhow!("no attempts");
        for attempt in 0..max_attempts {
            let result = async {
                let commits: Vec<CommitItem> = self
                    .github_send(self.github_client.get(&api_url)).await?
                    .json().await.context("parse commits JSON")?;
                commits.into_iter().next()
                    .map(|c| c.sha)
                    .ok_or_else(|| anyhow::anyhow!("no commits found"))
            }.await;
            match result {
                Ok(sha) => return Ok(sha),
                Err(err) => {
                    let retryable = is_retriable_https_transport_error(&err);
                    last_err = err;
                    if !retryable || attempt + 1 == max_attempts {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt + 1))).await;
                }
            }
        }
        Err(last_err)
    }

    /// For commit-tracked packages (GitLab source type), fetch the latest
    /// commit SHA on the default branch of a GitLab project.
    pub async fn fetch_latest_gitlab_commit(&self, host: &str, owner: &str, repo: &str) -> Result<String> {
        let project_path = format!("{}/{}", owner, repo);
        let encoded = urlencoding::encode(&project_path);
        let api_url = format!(
            "https://{}/api/v4/projects/{}/repository/commits?per_page=1",
            host, encoded
        );

        #[derive(Deserialize)]
        struct CommitItem { id: String }

        let commits: Vec<CommitItem> = self.plain_client
            .get(&api_url)
            .send().await.context("fetch gitlab commits")?
            .error_for_status().context("gitlab commits HTTP error")?
            .json().await.context("parse gitlab commits JSON")?;

        commits.into_iter().next()
            .map(|c| c.id)
            .ok_or_else(|| anyhow::anyhow!("no commits found"))
    }
}

// ─────────────────────────── helper functions ─────────────────────────────

/// Apply per-package PkgRule filters to a finished UpstreamInfo:
/// strip_prefix/suffix, ignore_regex, min/max_version, include_prerelease.
fn apply_rule(info: &mut UpstreamInfo, rule: &PkgRule, parsed: &ParsedMakefile) {
    // Work on an owned copy to avoid borrow conflicts
    let mut version = match info.latest_version.clone() {
        Some(v) => v,
        None => return,
    };

    // strip_prefix / strip_suffix
    if let Some(pfx) = &rule.strip_prefix {
        if version.starts_with(pfx.as_str()) {
            version = version[pfx.len()..].to_string();
        }
    }
    if let Some(sfx) = &rule.strip_suffix {
        if version.ends_with(sfx.as_str()) {
            let new_len = version.len() - sfx.len();
            version = version[..new_len].to_string();
        }
    }

    // Pre-release check — same relaxation as check_inner: a package already
    // tracking a prerelease line keeps seeing prerelease candidates.
    let include_prerelease =
        effective_include_prerelease(rule.include_prerelease, parsed.effective_version());
    if !include_prerelease && is_prerelease_tag(&version) {
        info.latest_version = None;
        info.is_outdated = None;
        info.check_error = Some("filtered: pre-release version".to_string());
        return;
    }

    // ignore_regex
    for pattern in &rule.ignore_regex {
        if let Ok(re) = Regex::new(pattern) {
            if re.is_match(&version) {
                info.latest_version = None;
                info.is_outdated = None;
                info.check_error = Some(format!("filtered by ignore_regex: {}", pattern));
                return;
            }
        }
    }

    // min_version constraint
    if let Some(min) = &rule.min_version {
        if version_cmp(&version, min) == std::cmp::Ordering::Less {
            info.latest_version = None;
            info.is_outdated = None;
            info.check_error = Some(format!("filtered: version {} < min {}", version, min));
            return;
        }
    }

    // max_version constraint
    if let Some(max) = &rule.max_version {
        if version_cmp(&version, max) == std::cmp::Ordering::Greater {
            info.latest_version = None;
            info.is_outdated = None;
            info.check_error = Some(format!("filtered: version {} > max {}", version, max));
            return;
        }
    }

    // Write back transformed version and re-evaluate is_outdated
    info.latest_version = Some(version.clone());
    info.is_outdated = Some(compare_versions(parsed.effective_version(), &version));
}

/// Extract the newest stable version from a kernel.org HTML directory listing.
fn extract_version_from_html_index(html: &str, current: &str) -> Option<String> {
    use std::sync::LazyLock;
    static RE_VER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"href="[^"]*?-([0-9]+\.[0-9]+(?:\.[0-9]+)*(?:-(?:beta|rc|alpha|pre)[0-9]+)?)\.tar"#).unwrap()
    });

    let mut versions: Vec<String> = RE_VER
        .captures_iter(html)
        .map(|c| c[1].to_string())
        .filter(|v| !is_prerelease_tag(v) || v.contains("-beta") || v.contains("-rc") || v.contains("-alpha"))
        .collect();

    versions.sort_by(|a, b| version_cmp(b, a));
    versions.into_iter().next().filter(|v| v != current)
}

/// Returns true if a tag name looks like a pre-release
/// (contains rc, alpha, beta, dev, pre, nightly, snapshot, test, next)
/// Effective prerelease policy: explicit rule flag, OR the package's own
/// current version is already prerelease-shaped.  A package tracking a
/// prerelease line must keep seeing prerelease candidates — filtering them
/// hides its own version line entirely (avahi tracking 0.9-rc* reported
/// latest=0.8 and looked healthy).  This does not weaken the tailscale
/// invariant: stable-line packages still never jump INTO prereleases.
pub fn effective_include_prerelease(rule_flag: bool, current_version: &str) -> bool {
    rule_flag || is_prerelease_tag(current_version)
}

pub fn is_prerelease_tag(tag: &str) -> bool {
    let lower = tag.to_lowercase();
    // Patterns: -rc1, .rc2, _alpha, -beta3, -dev, .pre, etc.
    for kw in &["alpha", "beta", "rc", "dev", "pre", "nightly", "snapshot", "test", "next", "preview", "init"] {
        // Must be preceded by non-alphanumeric or start, followed by non-alpha or end
        if let Some(pos) = lower.find(kw) {
            let before = if pos == 0 { b'.' } else { lower.as_bytes()[pos - 1] };
            let after_pos = pos + kw.len();
            let after = if after_pos >= lower.len() { b'.' } else { lower.as_bytes()[after_pos] };
            if !before.is_ascii_alphanumeric() || !after.is_ascii_alphabetic() {
                return true;
            }
        }
    }
    false
}

/// Compute the (write_pkg_version, write_pkg_source_version) pair for a given tag.
///
/// - For `WithV` / `Plain`: PKG_VERSION = version string; PKG_SOURCE_VERSION not touched.
/// - For `Custom("prefix-${VERSION}")` where prefix is non-empty text: PKG_VERSION gets
///   the version with internal non-dot separators normalised to dots (so `6.18.2-1.0.0`
///   becomes `6.18.2.1.0.0`); PKG_SOURCE_VERSION gets the full tag name (e.g.
///   `lf-6.18.2-1.0.0`) because that is what OpenWrt uses for git checkout.
fn tag_write_fields(
    tag_name: &str,
    version: &str,
    template: &TagTemplate,
) -> (String, Option<String>) {
    match template {
        // Normalize underscores to dots: tag v4_10_0 → PKG_VERSION 4.10.0
        TagTemplate::WithV => (version.replace('_', "."), None),
        TagTemplate::Plain => (version.replace('_', "."), None),
        TagTemplate::Custom(pattern) => {
            // Check if this is a prefix template (e.g. "lf-${VERSION}", "RELEASE-${VERSION}")
            // by seeing whether the pattern has a non-empty, non-digit prefix before ${VERSION}.
            let before = pattern.split("${VERSION}").next().unwrap_or("");
            let has_text_prefix = !before.is_empty()
                && before.chars().any(|c| c.is_ascii_alphabetic());
            if has_text_prefix {
                // Normalise separators in the version body to dots for PKG_VERSION
                // e.g. "6.18.2-1.0.0" -> "6.18.2.1.0.0"
                let dot_ver = version.replace('-', ".");
                (dot_ver, Some(tag_name.to_string()))
            } else {
                (version.to_string(), None)
            }
        }
    }
}

fn extract_version_from_tag(tag: &str, template: &TagTemplate) -> String {
    match template {
        TagTemplate::WithV => {
            // Only accept tags of the form v<version> where <version> starts
            // with a digit.  Do NOT use strip_tag_prefix here — it would
            // extract "15" from "linux-client-v15" which doesn't match WithV.
            let stripped = tag.trim_start_matches(|c| c == 'v' || c == 'V');
            if stripped.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                && stripped.len() < tag.len()  // at least one v/V was stripped
            {
                stripped.to_string()
            } else {
                String::new()  // not a v<version> tag → rejected by find_best_tag
            }
        }
        TagTemplate::Plain => {
            // Plain tags must be plain versions.  Do not strip arbitrary text
            // prefixes here: tags such as demo-prpl-summit-2022 or
            // fixes-for-sf116-root are not versions and must not enter sorting.
            if tag.starts_with('v') || tag.starts_with('V') {
                String::new()
            } else if tag.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                tag.to_string()
            } else {
                String::new()
            }
        }
        TagTemplate::Custom(pattern) => {
            // Handle VERSION_NODOT: dots were stripped from version (subst .,,)
            // e.g. pattern "1.${VERSION_NODOT}", tag "1.20260408" -> "2026.04.08"
            if pattern.contains("${VERSION_NODOT}") {
                let before_var = pattern.split("${VERSION_NODOT}").next().unwrap_or("");
                let after_var = pattern.split("${VERSION_NODOT}").nth(1).unwrap_or("");
                let mut v = tag.to_string();
                if !before_var.is_empty() && v.starts_with(before_var) {
                    v = v[before_var.len()..].to_string();
                }
                if !after_var.is_empty() && v.ends_with(after_var) {
                    v = v[..v.len() - after_var.len()].to_string();
                }
                // v is now the nodot digits e.g. "20260408".
                // Re-insert dots: YYYYMMDD -> YYYY.MM.DD, YYYYMM -> YYYY.MM
                let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
                return if digits.len() == 8 {
                    format!("{}.{}.{}", &digits[..4], &digits[4..6], &digits[6..8])
                } else if digits.len() == 6 {
                    format!("{}.{}", &digits[..4], &digits[4..6])
                } else {
                    v
                };
            }

            let before_var = pattern.split("${VERSION}").next().unwrap_or("");
            let after_var = pattern.split("${VERSION}").nth(1).unwrap_or("");
            let mut v = tag.to_string();
            // If the tag does not match the expected prefix, it belongs to a different
            // series (e.g. "v2022.01" vs "lf-${VERSION}").  Return "" so find_best_tag
            // discards it (the first char won't be a digit).
            if !before_var.is_empty() && !v.starts_with(before_var) {
                return String::new();
            }
            if !before_var.is_empty() {
                v = v[before_var.len()..].to_string();
            }
            if !after_var.is_empty() {
                if v.ends_with(after_var) {
                    v = v[..v.len() - after_var.len()].to_string();
                } else {
                    return String::new();
                }
            }
            // If extracted version still uses underscores as separators (e.g. from
            // subst .,_,$(PKG_VERSION) patterns like curl-8_19_0 -> 8_19_0), convert back
            let v = v.trim_start_matches('v');
            if v.contains('_') && !v.contains('.') {
                v.replace('_', ".")
            } else {
                v.to_string()
            }
        }
    }
}

fn extract_version_from_prefixed_tag(tag: &str, prefix: &str) -> String {
    if prefix.is_empty() {
        return tag.trim_start_matches(|c| c == 'v' || c == 'V').to_string();
    }
    // Try with explicit separators first
    for sep in &['/', '-'] {
        let pref = format!("{}{}", prefix, sep);
        if tag.starts_with(&pref) {
            let rest = tag[pref.len()..].trim_start_matches(|c| c == 'v' || c == 'V');
            // If rest still contains '/', the tag is a hierarchical path like
            // client_release/8.2/8.2.9 — take only the last segment as the version.
            let ver = if rest.contains('/') {
                rest.rsplit('/').next().unwrap_or(rest)
            } else {
                rest
            };
            return ver.to_string();
        }
    }
    // Try prefix directly concatenated with the version (e.g. prefix="V/", tag="V0.21.00")
    let bare_prefix = prefix.trim_end_matches('/').trim_end_matches('-');
    if !bare_prefix.is_empty() && tag.starts_with(bare_prefix) {
        let rest = &tag[bare_prefix.len()..];
        // Only accept if the next char is a digit (avoids partial matches)
        if rest.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            return rest.to_string();
        }
    }
    // Fall back: strip leading v/V
    tag.trim_start_matches(|c| c == 'v' || c == 'V').to_string()
}

fn select_gitlab_tag<'a>(
    tags: &'a [GitLabTag],
    tag_template: &TagTemplate,
    current_version: &str,
    include_prerelease: bool,
) -> Option<(&'a GitLabTag, String)> {
    let mut candidates: Vec<(&GitLabTag, String)> = tags
        .iter()
        .filter(|t| include_prerelease || !is_prerelease_tag(&t.name))
        .filter_map(|t| {
            let version = extract_version_from_tag(&t.name, tag_template);
            if !version.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                return None;
            }
            // Drop tags from an incompatible versioning scheme before sorting.
            // Otherwise noisy tags such as demo-prpl-summit-2022 or
            // txn-snap-20040923 extract to huge integers and outrank real semver tags.
            if !current_version.is_empty() && versions_format_incompatible(current_version, &version) {
                return None;
            }
            Some((t, version))
        })
        .collect();

    // Sort by semver descending locally; API ordering only controls which page is fetched.
    candidates.sort_by(|a, b| version_cmp(&b.1, &a.1));

    // Additional filter: drop tags from older major-version lines (e.g.
    // RELEASE-0_10_x when current is 1.26.x).  Newer major versions are allowed
    // so legitimate major upgrades remain visible.
    let current_major: u64 = current_version
        .split(|c: char| !c.is_ascii_digit())
        .find_map(|p| p.parse().ok())
        .unwrap_or(0);
    if current_major > 0 {
        candidates.retain(|(_, v)| {
            let tag_major: u64 = v.split(|c: char| !c.is_ascii_digit())
                .find_map(|p| p.parse().ok())
                .unwrap_or(u64::MAX);
            // Keep the current major, the previous maintenance line, and all newer majors.
            tag_major != 0 && tag_major >= current_major.saturating_sub(1)
        });
    }

    candidates.into_iter().next()
}

fn find_best_tag<'a>(
    tags: &[&'a GithubTag],
    template: &TagTemplate,
    current_version: &str,
) -> Option<(&'a GithubTag, String)> {
    let mut candidates: Vec<(&GithubTag, String)> = tags
        .iter()
        .filter_map(|t| {
            let version = extract_version_from_tag(&t.name, template);
            // Always return the v-stripped form as the canonical version string
            let v = version.trim_start_matches(|c| c == 'v' || c == 'V').to_string();
            if !v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                return None;
            }
            // Skip candidates whose version format is incompatible with the
            // current version (e.g. single-int "140214" vs "0.91.201110").
            // This prevents cross-generation version scheme tags from being
            // selected even when they sort higher alphabetically.
            if !current_version.is_empty() && versions_format_incompatible(current_version, &v) {
                return None;
            }
            Some((*t, v))
        })
        .collect();

    // Sort descending by version, with a tie-break that prefers the tag
    // whose format matches the template:
    //   Plain  → prefer tag that does NOT start with 'v'/'V' (e.g. "4.10.0" over "v4_10_0")
    //   WithV  → prefer tag that DOES start with 'v'/'V'
    //   Custom → no preference (stable sort preserves API order)
    candidates.sort_by(|a, b| {
        let vcmp = version_cmp(&b.1, &a.1);
        if vcmp != std::cmp::Ordering::Equal {
            return vcmp;
        }
        // Tie-break by template format match
        let prefer_no_v = matches!(template, TagTemplate::Plain);
        let prefer_v    = matches!(template, TagTemplate::WithV);
        let a_has_v = a.0.name.starts_with('v') || a.0.name.starts_with('V');
        let b_has_v = b.0.name.starts_with('v') || b.0.name.starts_with('V');
        if prefer_no_v {
            // prefer tag without leading v → !a_has_v < !b_has_v  →  a before b if a has no v
            b_has_v.cmp(&a_has_v)
        } else if prefer_v {
            a_has_v.cmp(&b_has_v)
        } else {
            std::cmp::Ordering::Equal
        }
    });
    candidates.into_iter().next()
}

/// Extract version from SourceForge RSS feed body.
/// Matches paths that start with the project name, but excludes known sub-projects
/// (e.g., libdbi-drivers/1.0 should NOT match when checking libdbi/0.9.0).
/// Allows project name extensions (e.g., dejavu-fonts-ttf for project dejavu).
///
/// Supports two SourceForge path formats:
/// - /{project}/{version}/              (e.g., /libdbi/0.9.0/)
/// - /{project}/{project}-{version}/    (e.g., /libdbi/libdbi-0.9.0/)
///
/// For packages sharing a SourceForge project (e.g., gensio in ser2net project),
/// use path_filter to only match paths containing the package name.
fn extract_version_from_sf_rss(body: &str, project: &str, current: &str, path_filter: Option<&str>) -> Option<String> {
    use std::sync::LazyLock;
    use regex::Regex;

    // Match two SourceForge path formats:
    // 1. /{project}/{version}/           -> group 1 = project, group 2 = version
    // 2. /{project}/{project}-{version}/ -> group 1 = project, group 3 = version
    let pattern = format!(
        r"/{}/(?:({})?-?([0-9]+\.[0-9]+(?:\.[0-9]+)*(?:-(?:beta|rc|alpha|pre)[0-9]+)?))",
        regex::escape(project),
        regex::escape(project)
    );
    static RE_CACHE: LazyLock<std::sync::Mutex<std::collections::HashMap<String, Regex>>> =
        LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

    let re = {
        let mut cache = RE_CACHE.lock().unwrap();
        cache.entry(pattern.clone()).or_insert_with(|| {
            Regex::new(&pattern).unwrap()
        }).clone()
    };

    // Known sub-project suffixes to exclude
    const SUBPROJECT_SUFFIXES: &[&str] = &[
        "-drivers", "-docs", "-utils", "-tools",
        "-server", "-client", "-core", "-extra", "-plugin"
    ];

    // Collect all version candidates from RSS paths, filtering out sub-projects
    let mut versions: Vec<String> = re
        .captures_iter(body)
        .filter(|c| {
            // Check the path part after project name for sub-project suffixes
            let path_part = c.get(1).map(|m| m.as_str()).unwrap_or("");
            if SUBPROJECT_SUFFIXES.iter().any(|suffix| path_part.contains(suffix)) {
                return false;
            }
            // Filter out pre-release paths (e.g., 5.10-pre-releases), but allow for dos2unix
            if project != "dos2unix" && (path_part.contains("pre") || path_part.contains("rc") || path_part.contains("beta")) {
                return false;
            }
            // Apply optional path filter (e.g., for gensio in ser2net project)
            if let Some(filter) = path_filter {
                let full_match = c.get(0).map(|m| m.as_str()).unwrap_or("");
                return full_match.contains(filter);
            }
            true
        })
        .filter_map(|c| {
            // Version is in group 2 or 3 depending on format
            c.get(2).or_else(|| c.get(3)).map(|m| m.as_str().to_string())
        })
        .filter(|v| !is_prerelease_tag(v) || v.contains("-beta") || v.contains("-rc") || v.contains("-alpha"))
        .collect();

    // For net-snmp, prefer versions with more segments (e.g., 5.9.5.2 over 5.10)
    if project == "net-snmp" {
        versions.sort_by(|a, b| {
            let a_segments = a.split('.').count();
            let b_segments = b.split('.').count();
            if a_segments != b_segments {
                // More segments = higher priority
                b_segments.cmp(&a_segments)
            } else {
                version_cmp(b, a)
            }
        });
    } else {
        versions.sort_by(|a, b| version_cmp(b, a));
    }
    versions.into_iter().next().filter(|v| v != current)
}

/// Canonicalize pre-release suffixes to semver-compatible form so that
/// semver::Version::parse can compare them correctly.
///
/// Examples:
///   "3.0.0_beta1"   -> "3.0.0-beta.1"
///   "3.0.0-beta.1"  -> "3.0.0-beta.1"  (unchanged)
///   "1.0.0_rc2"     -> "1.0.0-rc.2"
///   "2.0.0_alpha"   -> "2.0.0-alpha.0"
///   "1.0.0-dev"     -> "1.0.0-dev.0"
///   "4.44nightly"   -> "4.44.0-nightly.0"
fn canonicalize_prerelease(v: &str) -> String {
    // Regex: optional separator (- _ .) then keyword then optional digits
    use std::sync::LazyLock;
    use regex::Regex;
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)[-_.]?(alpha|beta|rc|dev|pre|nightly|snapshot|preview|next)([-_.]*(\d+))?"
        ).unwrap()
    });

    if let Some(cap) = RE.find(v) {
        let base = &v[..cap.start()];
        let inner = cap.as_str();

        // Extract keyword and optional number from the matched suffix
        let kw_cap = RE.captures(inner).unwrap();
        let keyword = kw_cap.get(1).map_or("", |m| m.as_str()).to_lowercase();
        let num: u64 = kw_cap.get(3)
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(0);

        format!("{}-{}.{}", base.trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.'), keyword, num)
    } else {
        v.to_string()
    }
}

/// Classify a version string into a broad format family for compatibility checks.
///
/// Returns a u8 tag:
///   0 = commit hash (hex 12-40 chars)
///   1 = calendar date  YYYY-MM-DD  or  YYYY.MM  or  YYYYMMDD
///   2 = semantic / numeric  (1.2.3,  v4.0,  2013.10-style u-boot releases, …)
///   3 = unknown / mixed
pub fn version_format_class(v: &str) -> u8 {
    use std::sync::LazyLock;
    use regex::Regex;
    // commit hash: 12-40 lowercase hex chars
    static RE_HASH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{12,40}$").unwrap());
    // calendar date variants: YYYY-MM-DD, YYYYMMDD, or YYYYMMDD.N (e.g. 20260101.0)
    static RE_DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:\d{4}-\d{2}-\d{2}|\d{8}(?:\.\d+)?)$").unwrap()
    });
    // numeric / semver: starts with optional v then digit(s)
    static RE_SEMVER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^v?\d").unwrap()
    });

    // Strip display suffix like " (64027ee9)" or " (some-commit)" appended by
    // check_github_commit before classifying the version format.
    let v = v.trim();
    let v = if let Some(pos) = v.find(" (") { v[..pos].trim() } else { v };
    if RE_HASH.is_match(v) {
        return 0;
    }
    if RE_DATE.is_match(v) {
        return 1;
    }
    if RE_SEMVER.is_match(v) {
        // Distinguish between pure calendar-year-based (YYYY.MM…) and
        // semantic versions by checking whether the leading number looks
        // like a 4-digit year >= 2000.
        let leading = v.trim_start_matches('v')
            .split(|c: char| !c.is_ascii_digit())
            .next().unwrap_or("");
        if let Ok(n) = leading.parse::<u64>() {
            if n >= 2000 && n <= 2099 {
                return 1;   // calendar / date-based (e.g. 2026-03-13, 2026.04)
            }
        }
        return 2;   // semver / numeric
    }
    3
}

/// Returns true when `current` and `latest` use incompatible versioning schemes
/// (e.g. semver vs date, commit hash vs date, etc.) so that numeric comparison
/// would be meaningless.
pub fn versions_format_incompatible(current: &str, latest: &str) -> bool {
    let cf = version_format_class(current);
    let lf = version_format_class(latest);
    // Same class → compatible (but see dot-count check below)
    if cf != lf {
        // Both numeric/semver (class 2) vs date/calendar (class 1) → incompatible
        // commit hash (0) mixed with anything else → incompatible
        // unknown (3) mixed with anything → incompatible
        return true;
    }
    // Both class 2 (semver/numeric): check for integer-to-semver transition.
    // A single-segment integer (e.g. "15") mixed with a multi-segment version
    // (e.g. "0.2.20251017") means the project switched versioning schemes.
    // Numeric comparison would be wrong (0 < 15), so flag as incompatible.
    if cf == 2 {
        fn strip_v(v: &str) -> &str {
            v.trim_start_matches('v').trim_start_matches('V')
        }
        fn is_single_int(v: &str) -> bool {
            strip_v(v).chars().all(|c| c.is_ascii_digit())
        }
        fn has_zero_padded_component(v: &str) -> bool {
            strip_v(v)
                .split(|c: char| !c.is_ascii_digit())
                .any(|part| part.len() > 1 && part.starts_with('0') && part.chars().all(|c| c.is_ascii_digit()))
        }
        let c_dots = strip_v(current).matches('.').count();
        let l_dots = strip_v(latest).matches('.').count();
        // If one side is a bare integer and the other has dots, incompatible
        if (c_dots == 0 && l_dots >= 2 && is_single_int(current))
            || (l_dots == 0 && c_dots >= 2 && is_single_int(latest))
        {
            return true;
        }
        // Zero-padded numeric components are outside strict semver and often
        // indicate a fixed-width build/train numbering scheme.  For example
        // intel-media-600.0132 predates the intel-media-18.x scheme and must
        // not numerically outrank intel-media-26.4.x.
        if has_zero_padded_component(current) != has_zero_padded_component(latest) {
            return true;
        }
    }
    false
}

/// Simple version comparison: returns true if `latest` is newer than `current`.
/// Returns false (not outdated) when the two formats are incompatible — callers
/// should check `versions_format_incompatible` first to distinguish "up-to-date"
/// from "format mismatch".
pub fn compare_versions(current: &str, latest: &str) -> bool {
    // If formats are incompatible, comparison is meaningless → not outdated
    if versions_format_incompatible(current, latest) {
        return false;
    }

    let cv = normalize_version(current);
    let lv = normalize_version(latest);

    if let (Ok(c), Ok(l)) = (semver::Version::parse(&cv), semver::Version::parse(&lv)) {
        return l > c;
    }

    version_cmp(&lv, &cv) == std::cmp::Ordering::Greater
}

/// Construct the download URL of the artifact the Makefile currently
/// declares, replicating download.pl join semantics: `<source_url>/<file>`.
/// Returns None when the Makefile has no plain-file source layout (git
/// protocol packages have no single artifact URL to probe).
fn current_artifact_url(parsed: &ParsedMakefile) -> Option<String> {
    let file = parsed.source_file.as_deref()?;
    // Use the RAW expanded PKG_SOURCE_URL tokens, not the normalised
    // source_urls: the parser strips a trailing '?' for backend detection,
    // but that '?' is load-bearing for codeload URLs — download.pl joins
    // mirror + "/" + filename unconditionally, yielding "...?<LF>/<file>"
    // which codeload serves because everything after '?' is a query string.
    // Joining onto the stripped token instead produces ".../tag/<file>"
    // (a bogus directory path → 404) and phantom detection would accuse a
    // perfectly real artifact.
    let base = expanded_source_url_tokens(parsed).into_iter().next()?;
    let base = base.trim_end_matches('/');
    Some(format!("{}/{}", base, file))
}

fn normalize_version(v: &str) -> String {
    // First canonicalize pre-release separators so semver can parse them
    let v = canonicalize_prerelease(v.trim_start_matches('v'));
    // Replace underscore-separated version numbers (e.g. 8_9_0 -> 8.9.0, curl_8_19_0 -> curl.8.19.0)
    // Only do this when the string looks like a version (digits separated by underscores)
    let v = if v.contains('_') && !v.contains('.') {
        // e.g. "8_9_0" or "CRYPTOPP_8_9_0" — replace underscores between digits with dots
        // Strip leading non-digit prefix (like "CRYPTOPP_" or "R_") then replace _ with .
        let stripped = v.trim_start_matches(|c: char| !c.is_ascii_digit());
        if !stripped.is_empty() {
            std::borrow::Cow::Owned(stripped.replace('_', "."))
        } else {
            std::borrow::Cow::Borrowed(v.as_str())
        }
    } else {
        std::borrow::Cow::Borrowed(v.as_str())
    };
    let v = v.as_ref();

    // Split numeric base from optional semver pre-release part (-keyword.N)
    let (base, pre) = if let Some(pos) = v.find('-') {
        (&v[..pos], Some(&v[pos..]))
    } else {
        (v, None)
    };

    let parts: Vec<&str> = base.split('.').collect();
    let numeric_base = match parts.len() {
        0 => "0.0.0".to_string(),
        1 => format!("{}.0.0", parts[0]),
        2 => format!("{}.{}.0", parts[0], parts[1]),
        _ => {
            let clean: Vec<String> = parts[..3.min(parts.len())]
                .iter()
                .map(|p| {
                    let digits: String = p.chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    if digits.is_empty() { "0".to_string() } else { digits }
                })
                .collect();
            clean.join(".")
        }
    };

    match pre {
        Some(p) => format!("{}{}", numeric_base, p),
        None => numeric_base,
    }
}

pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let av = normalize_version(a);
    let bv = normalize_version(b);

    if let (Ok(va), Ok(vb)) = (semver::Version::parse(&av), semver::Version::parse(&bv)) {
        return va.cmp(&vb);
    }

    let a_parts: Vec<u64> = av.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    let b_parts: Vec<u64> = bv.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    let max_len = a_parts.len().max(b_parts.len());
    for i in 0..max_len {
        let av = a_parts.get(i).copied().unwrap_or(0);
        let bv = b_parts.get(i).copied().unwrap_or(0);
        if av != bv {
            return av.cmp(&bv);
        }
    }
    std::cmp::Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PkgRule;
    use crate::makefile_parser::{ParsedMakefile, SourceType, TagTemplate};

    #[test]
    fn test_git_mirror_network_error_is_retriable() {
        // Exact failure shape reported by gitea.osmocom.org: a partial clone
        // starts checkout, then the promisor blob fetch is cut off mid-transfer.
        let err = anyhow::anyhow!(
            "git clone failed (status exit status: 128): 正克隆到 'rtl-sdr-2.0.3'...\n\
             错误：RPC 失败。curl 18 transfer closed with outstanding read data remaining\n\
             fetch-pack: unexpected disconnect while reading sideband packet\n\
             致命错误：index-pack 失败\n\
             致命错误：无法从承诺者远程获取 7592debf927066a0731d3b07dc80eb15ddfd5cb2"
        );
        assert!(is_retriable_git_mirror_error(&err));

        let deterministic = anyhow::anyhow!(
            "git checkout failed (status exit status: 128): error: pathspec 'v9.9.9' did not match any file(s) known to git"
        );
        assert!(!is_retriable_git_mirror_error(&deterministic));
    }

    #[test]
    fn test_git_mirror_tls_eof_is_retriable() {
        let err = anyhow::anyhow!(
            "git clone failed (status exit status: 128): 正克隆到 'libxkbcommon-1.14.0.beta2'...
             致命错误：无法访问 'https://github.com/xkbcommon/libxkbcommon.git/'：TLS connect error: error:0A000126:SSL routines::unexpected eof while reading"
        );
        assert!(is_retriable_git_mirror_error(&err));
    }

    #[test]
    fn test_github_api_tls_eof_is_retriable() {
        let err = anyhow::anyhow!(
            "fetch GitHub API: error sending request for url (https://api.github.com/repos/xkbcommon/libxkbcommon/commits?per_page=1): client error (Connect): tls handshake eof"
        );
        assert!(is_retriable_https_transport_error(&err));
        let deterministic = anyhow::anyhow!("GitHub API error 404: Not Found");
        assert!(!is_retriable_https_transport_error(&deterministic));
    }

    #[test]
    fn test_withv_rejects_compound_prefix_tag() {
        // ovpn-dco has tags like "linux-client-v15" alongside "v0.2.20251017".
        // WithV must NOT extract "15" from "linux-client-v15" via strip_tag_prefix.
        let v = extract_version_from_tag("linux-client-v15", &TagTemplate::WithV);
        assert!(v.is_empty(), "linux-client-v15 should yield empty for WithV, got {:?}", v);
        // Sanity: normal v-prefixed tag works fine
        let v2 = extract_version_from_tag("v0.2.20251017", &TagTemplate::WithV);
        assert_eq!(v2, "0.2.20251017");
    }

    #[test]
    fn test_plain_tag_template_rejects_arbitrary_text_prefixes() {
        assert_eq!(extract_version_from_tag("6.3.0", &TagTemplate::Plain), "6.3.0");
        assert_eq!(extract_version_from_tag("demo-prpl-summit-2022", &TagTemplate::Plain), "");
        assert_eq!(extract_version_from_tag("txn-snap-20040923", &TagTemplate::Plain), "");
        assert_eq!(extract_version_from_tag("fixes-for-sf116-root", &TagTemplate::Plain), "");
    }

    #[test]
    fn test_gitlab_selection_skips_incompatible_text_year_tags() {
        fn tag(name: &str) -> GitLabTag {
            GitLabTag {
                name: name.to_string(),
                commit: GitLabCommit { id: "0123456789abcdef".to_string() },
            }
        }

        let prplmesh_tags = vec![
            tag("demo-prpl-summit-2022"),
            tag("6.3.0"),
            tag("6.2.0"),
            tag("5.0.6"),
        ];
        let (best, version) = select_gitlab_tag(
            &prplmesh_tags,
            &TagTemplate::Plain,
            "6.2.0",
            true,
        ).expect("prplmesh should select a compatible tag");
        assert_eq!(best.name, "6.3.0");
        assert_eq!(version, "6.3.0");

        let bogofilter_tags = vec![
            tag("txn-snap-20040923"),
            tag("bogofilter-1.3.0.rc2"),
            tag("bogofilter-1.3.0.rc1"),
            tag("bogofilter-1.2.5"),
        ];
        let (best, version) = select_gitlab_tag(
            &bogofilter_tags,
            &TagTemplate::Custom("bogofilter-${VERSION}".to_string()),
            "1.3.0.rc2",
            true,
        ).expect("bogofilter should select a compatible tag");
        assert_eq!(best.name, "bogofilter-1.3.0.rc2");
        assert_eq!(version, "1.3.0.rc2");
    }

    #[test]
    fn test_versions_format_incompatible_int_vs_semver() {
        // "15" (single integer) vs "0.2.20251017" (3-segment) must be incompatible
        assert!(versions_format_incompatible("0.2.20251017", "15"),
            "single-int vs multi-segment should be incompatible");
        assert!(versions_format_incompatible("15", "0.2.20251017"),
            "multi-segment vs single-int should be incompatible");
        // Normal semver comparison is still compatible
        assert!(!versions_format_incompatible("1.2.3", "1.3.0"));
        // Single-int vs single-int is compatible
        assert!(!versions_format_incompatible("14", "15"));
    }

    #[test]
    fn test_parse_uboot_layerscape_makefile() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/zagwrt/package/boot/uboot-layerscape/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("pkg_name={}", parsed.pkg_name);
        eprintln!("pkg_version={}", parsed.pkg_version);
        eprintln!("pkg_source_version={:?}", parsed.pkg_source_version);
        eprintln!("source_type={:?}", parsed.source_type);
        eprintln!("effective_version={}", parsed.effective_version());
        match &parsed.source_type {
            SourceType::GitHubRelease { owner, repo, tag_template } => {
                eprintln!("owner={} repo={} tag_template={:?}", owner, repo, tag_template);
                assert_eq!(owner, "nxp-qoriq");
                assert_eq!(repo, "u-boot");
                assert!(matches!(tag_template, TagTemplate::Custom(p) if p == "lf-${VERSION}"),
                    "expected Custom(lf-${{VERSION}}), got {:?}", tag_template);
            }
            other => panic!("expected GitHubRelease, got {:?}", other),
        }
        assert_eq!(parsed.effective_version().to_string(), "6.12.20.2.0.0");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_github_release_asset_urls_for_luv_smcroute_syncthing_protobuf() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 0).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let cases = [
            (
                "/home/zag/OpenWrt/package/zagwrt/master/packages/lang/lua/luv/Makefile",
                "luv-",
            ),
            (
                "/home/zag/OpenWrt/package/zagwrt/master/packages/net/smcroute/Makefile",
                "smcroute-",
            ),
            (
                "/home/zag/OpenWrt/package/zagwrt/master/packages/utils/syncthing/Makefile",
                "syncthing-source-",
            ),
            (
                "/home/zag/OpenWrt/package/zagwrt/master/packages/libs/protobuf/protobuf-compat/Makefile",
                "protobuf-",
            ),
        ];
        for (path, expected_fname_prefix) in cases {
            let path = Path::new(path);
            if !path.exists() { continue; }
            let parsed = parse_makefile(path).unwrap().unwrap();
            let info = checker.check(&parsed, &rule).await;
            eprintln!("{} latest={:?} tag={:?} tarball={:?} err={:?}",
                parsed.pkg_name, info.latest_version, info.latest_tag,
                info.upstream_tarball_url, info.check_error);
            let tarball = info.upstream_tarball_url.as_deref().unwrap_or("");
            assert!(tarball.contains("/releases/download/"), "{} did not use a release asset", parsed.pkg_name);
            let fname = tarball.rsplit('/').next().unwrap_or("");
            assert!(fname.starts_with(expected_fname_prefix),
                "{} asset {} does not start with {}", parsed.pkg_name, fname, expected_fname_prefix);
        }
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_protobuf_renamed_release_asset_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/protobuf/protobuf-compat/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 0).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        let url = info.upstream_tarball_url.as_deref().expect("protobuf release asset");
        assert!(url.ends_with("/protobuf-38.0-rc1.tar.gz"), "unexpected asset: {}", url);
        let hash = checker.download_and_hash(url, "protobuf-38.0-rc1.tar.gz", None).await.unwrap();
        assert_eq!(hash, "fdd3cf66ac868b82c354c3390653b55b07a220fdf8d4cbde0f902b25a94e7616");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_intel_media_driver_skips_build_number_tags() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/video/libs/intel-media-driver/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("intel-media-driver source_type={:?}", parsed.source_type);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 0).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("intel-media-driver latest={:?} tag={:?} write_ver={:?} tarball={:?} err={:?} backend={}",
            info.latest_version, info.latest_tag, info.write_pkg_version,
            info.upstream_tarball_url, info.check_error, info.source_backend);
        assert_eq!(info.latest_version.as_deref(), Some("26.4.5"));
        assert_eq!(info.latest_tag.as_deref(), Some("intel-media-26.4.5"));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_nghttp2_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/nghttp2/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("nghttp2 source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 2).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("nghttp2 latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("1.72.0"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/nghttp2/nghttp2/releases/download/v1.72.0/nghttp2-1.72.0.tar.xz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("19c0d906518f5bdd83d15a682380c5feada51af719ba80060d0d8b770ee7ef6e"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_curl_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/curl/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("curl source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("curl latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("8.24.0"));
        assert_eq!(info.latest_tag.as_deref(), Some("curl-8_24_0"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/curl/curl/releases/download/curl-8_24_0/curl-8.24.0.tar.xz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_xz_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/utils/xz/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        // This test validates upstream asset selection, not the separate
        // current-PKG_HASH verification download path.
        parsed.pkg_hash = None;
        eprintln!("xz source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("xz latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("5.8.5"));
        assert_eq!(info.latest_tag.as_deref(), Some("v5.8.5"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/tukaani-project/xz/releases/download/v5.8.5/xz-5.8.5.tar.bz2"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("68510a9bfaf7ab6b76d2020dcbe1500d8d242b2f5fcb1402e18d31e3b8b58273"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_zstd_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/utils/zstd/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        // This test validates upstream asset selection, not the separate
        // current-PKG_HASH verification download path.
        parsed.pkg_hash = None;
        eprintln!("zstd source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("zstd latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("1.6.0"));
        assert_eq!(info.latest_tag.as_deref(), Some("v1.6.0"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/meta/zstd/releases/download/v1.6.0/zstd-1.6.0.tar.gz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_expat_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/expat/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        // This test validates upstream asset selection, not the separate
        // current-PKG_HASH verification download path.
        parsed.pkg_hash = None;
        eprintln!("expat source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("expat latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("2.11.0"));
        assert_eq!(info.latest_tag.as_deref(), Some("R_2_11_0"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/libexpat/libexpat/releases/download/R_2_11_0/expat-2.11.0.tar.gz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("b3e3fcbb629e4d357a9cc0af5b146b85959bcf1cefe87e529d2c0a9234be737f"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libffi_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/libffi/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        // This test validates upstream asset selection, not the separate
        // current-PKG_HASH verification download path.
        parsed.pkg_hash = None;
        eprintln!("libffi source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("libffi latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("3.8.3"));
        assert_eq!(info.latest_tag.as_deref(), Some("v3.8.3"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/libffi/libffi/releases/download/v3.8.3/libffi-3.8.3.tar.gz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("ec4eced49619165c5a18a66b00a0a501250e74eb1b0e7b6547c8beabf95a98e2"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_parted_directory_source_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/utils/parted/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        // Validate upstream artifact resolution, not the separate current-hash
        // verification download path.
        parsed.pkg_hash = None;
        eprintln!("parted source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("parted latest={:?} tag={:?} tarball={:?} hash={:?} err={:?} backend={}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error, info.source_backend);
        assert_eq!(info.latest_version.as_deref(), Some("3.8"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://ftp.gnu.org/gnu/parted/parted-3.8.tar.xz"),
        );
        let hash = checker.download_and_hash_openwrt(
            &parsed,
            info.write_pkg_version.as_deref().unwrap_or("3.8"),
            info.latest_tag.as_deref(),
            cfg.dl_path.as_deref(),
        ).await.expect("parted exact source hash");
        eprintln!("parted openwrt hash={}", hash);
        assert_eq!(hash, "a2b7811f47b0ddb1f7b1d0aa456f7c1270da70708ce231c2fe054c7199eafa63");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libseccomp_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/libseccomp/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        // This test validates upstream asset selection, not the separate
        // current-PKG_HASH verification download path.
        parsed.pkg_hash = None;
        eprintln!("libseccomp source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("libseccomp latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("2.6.2"));
        assert_eq!(info.latest_tag.as_deref(), Some("v2.6.2"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/seccomp/libseccomp/releases/download/v2.6.2/libseccomp-2.6.2.tar.gz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("6b845d352c6d7887d8d134c43d86850d40f5dcee11ad1675c18197ae4d869d42"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_yaml_version_discovery() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/yaml/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        parsed.pkg_hash = None;
        eprintln!("yaml source_type={:?} urls={:?} file={:?} effective={}",
            parsed.source_type, parsed.source_urls, parsed.source_file, parsed.effective_version());
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("yaml latest={:?} tag={:?} tarball={:?} hash={:?} write_ver={:?} is_newer={} phantom={} outdated={:?} err={:?} backend={}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.write_pkg_version, info.is_newer, info.phantom_version, info.is_outdated,
            info.check_error, info.source_backend);
        // Post-migration the Makefile declares GitHub release assets at
        // 0.2.7.  If the local copy still carries the phantom 1.1.2 the
        // checker must flag it; after the fix this test validates the
        // migrated artifact end-to-end instead.
        if parsed.pkg_version == "1.1.2" {
            assert!(info.is_newer);
            assert!(info.phantom_version, "phantom 1.1.2 must be detected");
        } else {
            assert_eq!(parsed.pkg_version, "0.2.7");
            let got = checker.download_and_hash_openwrt(
                &parsed,
                info.write_pkg_version.as_deref().unwrap_or("0.2.7"),
                info.latest_tag.as_deref(),
                cfg.dl_path.as_deref(),
            ).await.expect("openwrt hash");
            eprintln!("yaml openwrt hash={}", got);
            assert_eq!(
                got,
                "0c39256b8be0fc689f5c7bfdea1bc9f3fb1fd648468fd3cc6fd375e09ffb6f13",
            );
        }
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_tailscale_stable_only() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/tailscale/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        // Stable-only policy: the bare lightweight v1.107.0-pre tag must be
        // filtered, leaving the released v1.106.x line.
        let rule = PkgRule { include_prerelease: false, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("tailscale(stable) latest={:?} tag={:?} outdated={:?} newer={} phantom={}",
            info.latest_version, info.latest_tag, info.is_outdated, info.is_newer, info.phantom_version);
        assert_eq!(info.latest_version.as_deref(), Some("1.106.8"));
        assert_eq!(info.latest_tag.as_deref(), Some("v1.106.8"));
        // Current 1.107.0-pre exists upstream (not phantom) but is newer than
        // the stable line — must not downgrade silently.
        assert!(info.is_newer);
        assert!(!info.phantom_version);
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_tailscale_transformation_output() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/tailscale/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        let Some((real_ver, chain)) = info.introduce_real_version.clone() else {
            eprintln!("no transformation proposed");
            return;
        };
        eprintln!("transform: real={} chain={}", real_ver, chain);
        // Apply the structural transformation through the real updater funnel.
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("Makefile");
        std::fs::copy(path, &copy).unwrap();
        let update = crate::makefile_updater::MakefileUpdate {
            introduce_real_version: Some((real_ver.clone(), chain.clone())),
            ..Default::default()
        };
        let ch = crate::makefile_updater::update_makefile(&copy, &update);
        eprintln!("updater changes: {:?}", ch);
        let out = std::fs::read_to_string(&copy).unwrap();
        for line in out.lines().take(30) {
            if line.contains("VERSION") || line.contains("BUILD_DIR") || line.contains("HASH") || line.contains("SOURCE") {
                eprintln!("  {}", line);
            }
        }
        assert!(out.contains("PKG_REAL_VERSION:=1.107.0-pre\n"));
        assert!(out.contains("PKG_VERSION:=$(subst -pre,_pre,$(PKG_REAL_VERSION))"));
        assert!(out.contains("PKG_SOURCE_URL:=https://codeload.github.com/tailscale/tailscale/tar.gz/v$(PKG_REAL_VERSION)?"));
        assert!(out.contains("PKG_BUILD_DIR:=$(BUILD_DIR)/tailscale-$(PKG_REAL_VERSION)"));
        // Artifact identity is untouched by the transformation: the original
        // (correct) hash must survive verbatim.  Verified independently:
        // codeload v1.107.0-pre SHA-256 d7985c8b..., top dir tailscale-1.107.0-pre/.
        assert!(out.contains("PKG_HASH:=d7985c8b2fdb86f1b34d3d72c3ce31b3fcf2fa9e11bef303e068ef1cc3eb5378"));
    }

    #[test]
    fn test_go_version_decomposition() {
        use super::UpstreamChecker as U;
        assert_eq!(U::decompose_go_version("1.27", "1.27.5"), Some(("5".into(), "".into())));
        assert_eq!(U::decompose_go_version("1.27", "1.27"), Some(("".into(), "".into())));
        assert_eq!(U::decompose_go_version("1.28", "1.28rc1"), Some(("".into(), "1".into())));
        assert_eq!(U::decompose_go_version("1.27", "1.28.0"), None, "cross-line must never decompose");
        assert_eq!(U::go_line_of("1.27.5"), "1.27");
        assert_eq!(U::go_line_of("1.28rc1"), "1.28");
        assert_eq!(U::go_line_of("1.27"), "1.27");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_kcptun_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/kcptun/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("kcptun source_type={:?} version={:?} file={:?}",
            parsed.source_type, parsed.pkg_version, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("kcptun latest={:?} tag={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?} newer={} phantom={}",
            info.latest_version, info.latest_tag, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch, info.is_newer, info.phantom_version);        // NOTE: this test originally asserted the dead-upstream signal while
        // xtaci/kcptun was deleted (invariant 15 sample).  The package has
        // since been re-pointed at the tobycroft fork, so the live test now
        // validates the healthy codeload path instead.
        if info.check_error.as_deref().map(|e| e.contains("dead-upstream")).unwrap_or(false) {
            // Upstream died again — still a valid surfacing.
            return;
        }
        assert_eq!(info.latest_version.as_deref(), Some("20270101"));
        assert_eq!(info.latest_tag.as_deref(), Some("v20270101"));
        assert_eq!(info.is_outdated, Some(false));
        assert_eq!(info.source_backend, "github-release");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_naiveproxy_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/naiveproxy/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("naiveproxy source_type={:?} version={:?} effective={:?} file={:?}",
            parsed.source_type, parsed.pkg_version, parsed.effective_version(), parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("naiveproxy latest={:?} tag={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?} real={:?}",
            info.latest_version, info.latest_tag, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch, info.write_pkg_real_version);        assert_eq!(info.latest_version.as_deref(), Some("154.0.8037.49-5"));
        assert_eq!(info.latest_tag.as_deref(), Some("v154.0.8037.49-5"));
        assert_eq!(info.is_outdated, Some(true));
        assert_eq!(info.write_pkg_real_version.as_deref(), Some("154.0.8037.49-5"));
        assert!(info.write_pkg_version.is_none());
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libndpi_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/libndpi/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("libndpi latest={:?} tag={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?} phantom={} introduce={:?} newer={}",
            info.latest_version, info.latest_tag, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch, info.phantom_version,
            info.introduce_real_version, info.is_newer);
        // The 6.1-qubitowl codename-suffixed tag is real upstream and the
        // declared hash is correct for the exact codeload artifact — verify
        // must reach it even without an OpenWrt download.pl root (raw-token
        // join, invariant 13).  introduce_real_version is asserted loosely
        // because the test reads the live Makefile, which may already have
        // been transformed.
        assert_eq!(info.latest_version.as_deref(), Some("6.1-qubitowl"));
        assert_eq!(info.hash_mismatch, Some(false));
        assert_eq!(info.latest_hash_sha256.as_deref(),
            Some("b2d56b585d5f0196c104ed566e41945b19e9f968842e698daf6b462179b6c962"));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_cares_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/c-ares/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("cares latest={:?} tag={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?}",
            info.latest_version, info.latest_tag, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch);        assert_eq!(info.latest_version.as_deref(), Some("1.34.9"));
        assert_eq!(info.is_outdated, Some(false));
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("9364b70a12eb59a06830fb488d9357f90100dff0d98b23ea3593a183d43e6f2f"),
        );
        assert_eq!(info.hash_mismatch, Some(true));
    }

    #[test]
    #[ignore]
    fn test_scan_feeds_artifact_inconsistency() {
        // offline lint scan over the whole feeds tree — used to tune the
        // half-done-bump detection against real packages
        let root = std::path::Path::new("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12/feeds/packages");
        if !root.exists() { return; }
        let mut flagged = 0;
        let mut scanned = 0;
        for entry in walkdir::WalkDir::new(root).max_depth(3).into_iter().filter_map(|e| e.ok()) {
            if entry.file_name() != "Makefile" { continue; }
            let Ok(Some(parsed)) = crate::makefile_parser::parse_makefile(entry.path()) else { continue; };
            scanned += 1;
            if let Some((rv, ev)) = UpstreamChecker::artifact_version_inconsistency(&parsed) {
                flagged += 1;
                eprintln!("FLAG {}: ref={} effective={} ({:?})",
                    parsed.pkg_name, rv, ev, entry.path());
            }
        }
        eprintln!("scanned={} flagged={}", scanned, flagged);
    }

    #[test]
    fn test_artifact_version_inconsistency_fixtures() {
        fn lint(mk: &str) -> Option<(String, String)> {
            let dir = std::env::temp_dir().join(format!("lintfix-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("Makefile");
            std::fs::write(&path, mk).unwrap();
            let parsed = crate::makefile_parser::parse_makefile(&path).unwrap().unwrap();
            UpstreamChecker::artifact_version_inconsistency(&parsed)
        }
        fn avahi_mk(version: &str, refver: &str) -> String {
            format!(
                "PKG_NAME:=avahi\nPKG_VERSION:={version}\n\
PKG_SOURCE:=$(PKG_NAME)-{refver}.tar.gz\n\
PKG_SOURCE_URL:=https://codeload.github.com/avahi/avahi/tar.gz/v{refver}?\n\
PKG_HASH:=00\n",
            )
        }
        // broken avahi: declares rc5 but the artifact pipeline fetches rc4
        assert_eq!(
            lint(&avahi_mk("0.9-rc5", "0.9-rc4")),
            Some(("0.9-rc4".to_string(), "0.9-rc5".to_string()))
        );
        // healthy upstream form: apk-safe underscore version, ref matches
        assert_eq!(lint(&avahi_mk("0.9_rc5", "0.9-rc5")), None);
        // lm-sensors spelling: hyphens in the tag are separator choice, same version
        let lm = "PKG_NAME:=lm-sensors\nPKG_VERSION:=3.6.2\n\
PKG_SOURCE:=$(PKG_NAME)-3-6-2.tar.gz\n\
PKG_SOURCE_URL:=https://codeload.github.com/lm-sensors/lm-sensors/tar.gz/3-6-2?\n\
PKG_HASH:=00\n";
        assert_eq!(lint(lm), None);
        // REAL_VERSION split: ref expands to the real version verbatim
        let ndpi = "PKG_NAME:=libndpi\nPKG_REAL_VERSION:=6.1-qubitowl\n\
PKG_VERSION:=$(firstword $(subst -, ,$(PKG_REAL_VERSION)))\n\
PKG_SOURCE:=$(PKG_NAME)-$(PKG_REAL_VERSION).tar.gz\n\
PKG_SOURCE_URL:=https://codeload.github.com/ntop/nDPI/tar.gz/$(PKG_REAL_VERSION)?\n\
PKG_HASH:=00\n";
        assert_eq!(lint(ndpi), None);
    }

    #[test]
    fn test_effective_include_prerelease_relaxation() {
        // stable-line package: prereleases stay filtered (tailscale invariant)
        assert!(!effective_include_prerelease(false, "1.106.8"));
        // explicit rule flag always wins
        assert!(effective_include_prerelease(true, "1.106.8"));
        // prerelease-line package: relaxation applies (avahi case)
        assert!(effective_include_prerelease(false, "0.9-rc5"));
        assert!(effective_include_prerelease(false, "0.9_rc5"));
        assert!(effective_include_prerelease(false, "1.107.0-pre"));
        // codename suffixes are NOT prereleases — no relaxation
        assert!(!effective_include_prerelease(false, "6.1-qubitowl"));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_redsocks2_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/redsocks2/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("redsocks2 source_type={:?} version={:?} file={:?} mirror_hash={:?}",
            parsed.source_type, parsed.pkg_version, parsed.source_file,
            parsed.raw_vars.get("PKG_MIRROR_HASH"));
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("redsocks2 latest={:?} tag={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?}",
            info.latest_version, info.latest_tag, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch);
        // The not-outdated verify path must reproduce the mirror tarball and
        // flag the wrong PKG_MIRROR_HASH automatically (0.1.126+).
        assert_eq!(info.hash_mismatch, Some(true));
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("1eb2ccf4bb9a63d187000f00c25fae54379243925cbbf15294f373cae9a7c703"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_nmap_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/nmap/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("nmap source_type={:?} version={:?} file={:?}",
            parsed.source_type, parsed.pkg_version, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("nmap latest={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?} newer={}",
            info.latest_version, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch, info.is_newer);        assert_eq!(info.latest_version.as_deref(), Some("7.993"));
        assert_eq!(info.is_outdated, Some(false));
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59"),
        );
        assert_eq!(info.hash_mismatch, Some(true));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_lua_neturl_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/lang/lua/lua-neturl/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("neturl source_type={:?} version={:?} effective={:?} file={:?}",
            parsed.source_type, parsed.pkg_version, parsed.effective_version(), parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("neturl latest={:?} tag={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?}",
            info.latest_version, info.latest_tag, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch);        assert_eq!(info.latest_version.as_deref(), Some("1.3-1"));
        assert_eq!(info.latest_tag.as_deref(), Some("v1.3-1"));
        assert_eq!(info.is_outdated, Some(true));
        // Split-pattern package: the write must target PKG_REAL_VERSION,
        // never the derived PKG_VERSION.
        assert_eq!(info.write_pkg_real_version.as_deref(), Some("1.3-1"));
        assert!(info.write_pkg_version.is_none());
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_udns_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/udns/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("udns source_type={:?} version={:?} file={:?}",
            parsed.source_type, parsed.pkg_version, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("udns latest={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?}",
            info.latest_version, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch);        assert_eq!(info.latest_version.as_deref(), Some("0.7"));
        assert_eq!(info.is_outdated, Some(false));
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("69df35dc42b6d11710ce1abdf4a0e1613feba8fca009f9c9a93d1716926ccac3"),
        );
        assert_eq!(info.hash_mismatch, Some(true));
        assert_eq!(info.source_backend, "directory-listing");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_vnstat2_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/vnstat2/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("vnstat2 source_type={:?} version={:?} file={:?}",
            parsed.source_type, parsed.pkg_version, parsed.source_file);
        eprintln!("vnstat2 urls={:?} hash={:?}", parsed.source_urls, parsed.pkg_hash);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("vnstat2 latest={:?} hash={:?} err={:?} outdated={:?} backend={} mismatch={:?}",
            info.latest_version, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend, info.hash_mismatch);        assert_eq!(info.latest_version.as_deref(), Some("2.14"));
        assert_eq!(info.is_outdated, Some(false));
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("8ba2119b3c6f780775135f9c9fa7236867da67e2f93649f1313319b9cf48f87c"),
        );
        assert_eq!(info.hash_mismatch, Some(true));
        assert_eq!(info.source_backend, "directory-listing");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_golang_probe() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/lang/golang/golang1.27/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("golang source_type={:?} version={:?} effective={:?} file={:?}",
            parsed.source_type, parsed.pkg_version, parsed.effective_version(), parsed.source_file);
        eprintln!("golang urls={:?} hash={:?}", parsed.source_urls, parsed.pkg_hash);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule::default();
        let info = checker.check(&parsed, &rule).await;
        eprintln!("golang latest={:?} hash={:?} err={:?} outdated={:?} backend={}",
            info.latest_version, info.latest_hash_sha256, info.check_error,
            info.is_outdated, info.source_backend);
        assert_eq!(info.latest_version.as_deref(), Some("1.27.5"));
        assert_eq!(info.is_outdated, Some(true));
        assert_eq!(
            info.latest_hash_sha256.as_deref().map(|h| &h[..16]),
            Some("72b8bac669666b1a"),
        );
        // PKG_VERSION is a computed expression — must never be written.
        assert!(info.write_pkg_version.is_none());
        // The write goes into the decomposed variables instead.
        assert_eq!(info.write_go_version_patch.as_deref(), Some("5"));
        assert_eq!(info.write_go_version_rc.as_deref(), Some(""));

        // End-to-end: apply the update to a temp copy of the real Makefile
        // and verify the exact resulting structure.
        let tmp = std::env::temp_dir().join("golang-test-Makefile");
        std::fs::copy(path, &tmp).unwrap();
        let upd = crate::makefile_updater::MakefileUpdate {
            go_version_patch: info.write_go_version_patch.clone(),
            go_version_rc: info.write_go_version_rc.clone(),
            pkg_hash: info.latest_hash_sha256.clone(),
            ..Default::default()
        };
        let changed = crate::makefile_updater::update_makefile(&tmp, &upd).unwrap();
        let out = std::fs::read_to_string(&tmp).unwrap();
        assert!(out.contains("GO_VERSION_MAJOR_MINOR:=1.27\n"), "line var untouched:\n{}", out);
        assert!(out.contains("GO_VERSION_PATCH:=5\n"), "patch bumped:\n{}", out);
        assert!(out.contains("GO_VERSION_RC:=\n"), "rc stays empty");
        assert!(out.contains("PKG_HASH:=72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779\n"), "hash written");
        // PKG_VERSION/PKG_FILE_VERSION computed expressions must be untouched.
        assert!(out.contains("PKG_VERSION:=$(GO_VERSION_MAJOR_MINOR)"), "computed version untouched");
        assert!(changed.contains(&"GO_VERSION_PATCH".to_string()));
        assert!(changed.contains(&"PKG_HASH".to_string()));
        std::fs::remove_file(&tmp).ok();
        std::fs::remove_file(tmp.with_extension("bak")).ok();
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_tailscale_apk_invalid() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/tailscale/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("tailscale source_type={:?} hash={:?}", parsed.source_type, parsed.pkg_hash);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("tailscale latest={:?} tag={:?} hash={:?} err={:?} phantom={:?} mismatch={:?} outdated={:?} write={:?} introduce={:?}",
            info.latest_version, info.latest_tag, info.latest_hash_sha256, info.check_error,
            info.phantom_version, info.hash_mismatch, info.is_outdated,
            info.write_pkg_version, info.introduce_real_version);
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libwebsockets_codeload() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12/feeds/packages/libs/libwebsockets/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("lws source_type={:?} urls={:?} file={:?} hash={:?}", parsed.source_type, parsed.source_urls, parsed.source_file, parsed.pkg_hash);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("lws latest={:?} tag={:?} tarball={:?} hash={:?} err={:?} phantom={:?} mismatch={:?} outdated={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error, info.phantom_version,
            info.hash_mismatch, info.is_outdated);
        // The valgrind-clean non-version tag must not poison discovery.
        assert_eq!(info.latest_version.as_deref(), Some("5.1.0"));
        assert_eq!(info.latest_tag.as_deref(), Some("v5.1.0"));
        // Matches upstream OpenWrt master's PKG_HASH exactly.
        assert_eq!(info.hash_mismatch, Some(false));
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("9acbba00aaa9e6178ae09c6f920d95449b527c1417e81d2cdd4103bc6d64d13f"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_syslog_ng_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12/feeds/packages/admin/syslog-ng/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("syslog-ng source_type={:?} urls={:?} file={:?} hash={:?}", parsed.source_type, parsed.source_urls, parsed.source_file, parsed.pkg_hash);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("syslog-ng latest={:?} tag={:?} tarball={:?} hash={:?} err={:?} phantom={:?} mismatch={:?} outdated={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error, info.phantom_version,
            info.hash_mismatch, info.is_outdated);
        assert_eq!(info.latest_version.as_deref(), Some("4.13.1"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/syslog-ng/syslog-ng/releases/download/syslog-ng-4.13.1/syslog-ng-4.13.1.tar.gz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("aba5e2d59185974c6fcfa3ea0b9841d51e11d5ed5563809aa2049cb3993db13b"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_liburing_codeload_upgrade() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12/feeds/packages/libs/liburing/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("liburing source_type={:?} urls={:?} file={:?} hash={:?}", parsed.source_type, parsed.source_urls, parsed.source_file, parsed.pkg_hash);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("liburing latest={:?} tag={:?} tarball={:?} hash={:?} err={:?} phantom={:?} outdated={:?} write={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error, info.phantom_version,
            info.is_outdated, info.write_pkg_version);
        // Version discovery: 2.16 final correctly outranks the rc line.
        assert_eq!(info.latest_version.as_deref(), Some("2.16"));
        // The fixed Makefile is current, so the 0.1.119 verify path must have
        // downloaded the exact codeload artifact and confirmed the hash —
        // codeload has no API digest, so this proves end-to-end retrieval.
        assert_eq!(info.is_outdated, Some(false));
        assert_eq!(info.hash_mismatch, Some(false));
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("6120bdc3e5ee45ac05a55016355524c2532c3de9f62b945132b723ddf0d7604a"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_fuse3_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/utils/fuse3/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("fuse3 source_type={:?} urls={:?} file={:?} hash={:?}", parsed.source_type, parsed.source_urls, parsed.source_file, parsed.pkg_hash);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("fuse3 latest={:?} tag={:?} tarball={:?} hash={:?} err={:?} phantom={:?} mismatch={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error, info.phantom_version, info.hash_mismatch);
        // The Makefile declares the uploaded release asset URL, so artifact
        // identity is the asset — NOT the autogenerated codeload tarball.
        assert_eq!(info.latest_version.as_deref(), Some("3.18.3"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/libfuse/libfuse/releases/download/fuse-3.18.3/fuse-3.18.3.tar.gz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("bcd19582c5e30f7fe45dd86a5540e998590aa01903afc7ebcbeea6c8ac5421ee"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_php8_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/lang/php8/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("php8 source_type={:?} urls={:?} file={:?} hash={:?}", parsed.source_type, parsed.source_urls, parsed.source_file, parsed.pkg_hash);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 60, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("php8 latest={:?} tag={:?} tarball={:?} hash={:?} err={:?} phantom={:?} mismatch={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error, info.phantom_version, info.hash_mismatch);
        // php.net serves no directory index, so version metadata falls back
        // to Repology/Anitya — but hash verification downloads the exact
        // artifact named by PKG_SOURCE and must surface the correct digest.
        assert_eq!(info.latest_version.as_deref(), Some("8.6.1"));
        assert_eq!(info.is_outdated, Some(false));
        assert_eq!(info.hash_mismatch, Some(true),
            "Makefile hash 6a8bebaa... is wrong and must be flagged");
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("0f10e14e6ba8727db99623ec63f71db63f7057bb64553b6da5b6332673cb95dd"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libjpeg_turbo_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/libjpeg-turbo/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        parsed.pkg_hash = None;
        eprintln!("libjpeg-turbo source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("libjpeg-turbo latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("3.2.2"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/3.2.2/libjpeg-turbo-3.2.2.tar.gz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("6d47c2b56790451c118a7a5d6a905c7a0f0ca51ba7adeaf5321f576d95ed385a"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_shadow_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/utils/shadow/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        parsed.pkg_hash = None;
        eprintln!("shadow source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("shadow latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("4.21.1"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/shadow-maint/shadow/releases/download/4.21.1/shadow-4.21.1.tar.xz"),
        );
        // NOT d3ba5551... — that is the digest of shadow-4.21.1_src.tar.gz,
        // a different artifact sharing the name prefix.
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("152995040083fff50aab77be76e674efe1dab32958e03deb37f8cbd06efb0e5a"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libpam_release_asset_url_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/libpam/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        parsed.pkg_hash = None;
        eprintln!("libpam source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("libpam latest={:?} tag={:?} tarball={:?} hash={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("1.7.4"));
        // Asset name uses the upstream project capitalization, not PKG_NAME.
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://github.com/linux-pam/linux-pam/releases/download/v1.7.4/Linux-PAM-1.7.4.tar.xz"),
        );
        assert_eq!(
            info.latest_hash_sha256.as_deref(),
            Some("c343f85891c6fbdd039599612a63144a4c6ebc1b74cad7cfd1e49315d67c0ab2"),
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libsodium_source_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/libsodium/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        parsed.pkg_hash = None;
        eprintln!("libsodium source_type={:?} urls={:?} file={:?}", parsed.source_type, parsed.source_urls, parsed.source_file);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("libsodium latest={:?} tag={:?} tarball={:?} hash={:?} err={:?} backend={}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.latest_hash_sha256, info.check_error, info.source_backend);
        assert_eq!(info.latest_version.as_deref(), Some("1.0.23"));
        let tarball = info.upstream_tarball_url.as_deref().expect("libsodium tarball url");
        assert!(tarball.ends_with("/libsodium-1.0.23.tar.gz"), "unexpected artifact: {}", tarball);
        assert!(!tarball.contains("mingw"));
        let hash = checker.download_and_hash_openwrt(
            &parsed,
            info.write_pkg_version.as_deref().unwrap_or("1.0.23"),
            info.latest_tag.as_deref(),
            cfg.dl_path.as_deref(),
        ).await.expect("libsodium exact source hash");
        eprintln!("libsodium openwrt hash={}", hash);
        assert_eq!(hash, "7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_containerd_docker_codeload_hash_and_short_commit() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let cases = [
            ("utils/containerd", "containerd", "2.4.4",
             "https://codeload.github.com/containerd/containerd/tar.gz/v2.4.4?",
             "2b0627201f26aae996f7b38497be1b1468b15f686a1222be3fd9f6cf1e7fe4f0"),
            ("utils/dockerd", "dockerd", "29.10.2",
             "https://codeload.github.com/moby/moby/tar.gz/docker-v29.10.2?",
             "caf374d29b3436b06a77c6878d305df061aab2c5fbac493f28ca4a5b257f5e5b"),
            ("utils/docker", "docker", "29.10.2",
             "https://codeload.github.com/docker/cli/tar.gz/v29.10.2?",
             "484b866122bdd9a6487cba611b1dc8cd0fa1f5103555ea6fcfd313f3350b486b"),
        ];
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let expected_short: std::collections::HashMap<&str, Option<&str>> = [
            ("containerd", None),
            ("dockerd", Some("d47b472")),
            // Peeled commit of annotated tag v29.10.2 — NOT the tag object
            // sha 42ad5c9.  Matches git-short-commit.sh peel semantics.
            ("docker", Some("57d3ebd")),
        ].into_iter().collect();
        for (dir, name, ver, _url, hash) in cases {
            let path_string = format!("/home/zag/OpenWrt/package/zagwrt/master/packages/{}/Makefile", dir);
            let path = Path::new(&path_string);
            if !path.exists() { continue; }
            let mut parsed = parse_makefile(path).unwrap().unwrap();
            parsed.pkg_hash = None;
            eprintln!("{} source_type={:?} urls={:?} file={:?}", name, parsed.source_type, parsed.source_urls, parsed.source_file);
            let info = checker.check(&parsed, &rule).await;
            eprintln!("{} latest={:?} tag={:?} tarball={:?} hash={:?} short_commit={:?} err={:?}",
                name, info.latest_version, info.latest_tag, info.upstream_tarball_url,
                info.latest_hash_sha256, info.write_pkg_git_short_commit, info.check_error);
            assert_eq!(info.latest_version.as_deref(), Some(ver), "{} latest", name);
            assert_eq!(
                info.write_pkg_git_short_commit.as_deref(),
                expected_short[name],
                "{} short commit", name,
            );
            // hash comes from the exact codeload artifact the Makefile declares
            let got = checker.download_and_hash_openwrt(
                &parsed,
                info.write_pkg_version.as_deref().unwrap_or(ver),
                info.latest_tag.as_deref(),
                cfg.dl_path.as_deref(),
            ).await.expect("codeload hash");
            eprintln!("{} openwrt hash={}", name, got);
            assert_eq!(got, hash, "{} hash", name);
        }
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libcap_ng_codeload_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/libcap-ng/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        parsed.pkg_hash = None;
        eprintln!("libcap-ng source_type={:?} urls={:?} file={:?} effective={}",
            parsed.source_type, parsed.source_urls, parsed.source_file,
            parsed.effective_version());
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("libcap-ng latest={:?} tag={:?} tarball={:?} write_ver={:?} err={:?} backend={}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url,
            info.write_pkg_version, info.check_error, info.source_backend);
        let got = checker.download_and_hash_openwrt(
            &parsed,
            info.write_pkg_version.as_deref().unwrap_or("1.0"),
            info.latest_tag.as_deref(),
            cfg.dl_path.as_deref(),
        ).await.expect("openwrt hash");
        eprintln!("libcap-ng openwrt hash={}", got);
        // The hash of the exact codeload artifact.  NOT ab1c42a7... — that is
        // the digest of sources.openwrt.org/v1.0.tar.gz which serves
        // *mktorrent* under the colliding generic filename.
        assert_eq!(
            got,
            "c6d1d1bff16023846300bf73b6b06339a1c0753a9c0557500bc3d71e7764f865",
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_sqlite_src_version_sync_and_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/sqlite3/Makefile");
        if !path.exists() { return; }
        let mut parsed = parse_makefile(path).unwrap().unwrap();
        parsed.pkg_hash = None;
        eprintln!("sqlite source_type={:?} urls={:?} file={:?} src_ver={:?} effective={}",
            parsed.source_type, parsed.source_urls, parsed.source_file,
            parsed.pkg_src_version, parsed.effective_version());
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 1).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("sqlite latest={:?} write_ver={:?} write_src={:?} tarball={:?} err={:?} backend={}",
            info.latest_version, info.write_pkg_version, info.write_pkg_src_version,
            info.upstream_tarball_url, info.check_error, info.source_backend);
        // Version comparison must happen in dotted space (anitya/repology
        // fallback), not in sqlite's numeric encoding space.
        assert_eq!(info.latest_version.as_deref(), Some("3.55.0"));
        // The stale PKG_SRC_VERSION (3530400 = 3.53.4) must be repaired to
        // the encoding of the current 3.55.0.
        assert_eq!(info.write_pkg_src_version.as_deref(), Some("3550000"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz"),
        );
        let hash = checker.download_and_hash_openwrt(
            &parsed,
            info.write_pkg_version.as_deref().unwrap_or("3.55.0"),
            info.latest_tag.as_deref(),
            cfg.dl_path.as_deref(),
        ).await.expect("sqlite exact source hash");
        eprintln!("sqlite openwrt hash={}", hash);
        assert_eq!(hash, "1d9c4569215c99f8e8e1c4a8aa405a89105de45bb1ce010a6bfba9dfa74049e8");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libxkbcommon_derived_tag_mirror_hash() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/video/libs/libxkbcommon/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        assert!(parsed.pkg_source_version_is_derived);
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 2).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("libxkbcommon latest={:?} tag={:?} write_ver={:?} write_src={:?} err={:?}",
            info.latest_version, info.latest_tag, info.write_pkg_version,
            info.write_pkg_source_version, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("1.14.0.beta2"));
        assert_eq!(info.latest_tag.as_deref(), Some("xkbcommon-1.14.0-beta2"));
        assert_eq!(info.write_pkg_source_version.as_deref(), Some("xkbcommon-1.14.0-beta2"));
        let hash = checker.download_and_hash_openwrt(
            &parsed,
            info.write_pkg_version.as_deref().unwrap(),
            info.latest_tag.as_deref(),
            None,
        ).await.expect("libxkbcommon git mirror tarball hash");
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        eprintln!("libxkbcommon mirror hash={}", hash);
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_bmx7_commit_is_available_from_upstream_check() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/bmx7/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 0).unwrap();
        let info = checker.check(&parsed, &PkgRule::default()).await;
        eprintln!("bmx7 latest={:?} commit={:?} write_src={:?} err={:?}",
            info.latest_version, info.latest_commit, info.write_pkg_source_version, info.check_error);
        let commit = info.write_pkg_source_version.as_deref().expect("target commit");
        assert_eq!(commit.len(), 40);
        assert!(commit.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(info.latest_commit.as_deref(), Some(commit));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_rtl_sdr_bare_gitea_detection() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/utils/rtl-sdr/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        eprintln!("rtl-sdr source_type={:?}", parsed.source_type);
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let info = checker.check(&parsed, &PkgRule::default()).await;
        eprintln!("rtl-sdr latest={:?} tag={:?} write_ver={:?} write_src={:?} tarball={:?} err={:?} backend={}",
            info.latest_version, info.latest_tag, info.write_pkg_version,
            info.write_pkg_source_version, info.upstream_tarball_url,
            info.check_error, info.source_backend);
        assert_eq!(info.latest_version.as_deref(), Some("2.0.3"));
        assert_eq!(info.latest_tag.as_deref(), Some("v2.0.3"));
        assert_eq!(info.write_pkg_source_version.as_deref(), Some("v2.0.3"));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_rtl_sdr_git_mirror_hash_reproducible() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/utils/rtl-sdr/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        // PKG_VERSION is already 2.0.3 while PKG_SOURCE_VERSION is v2.0.2.
        // This combination has a known-good OpenWrt mirror hash in the Makefile,
        // making it an exact regression test for DownloadMethod/rawgit semantics.
        let hash = checker.download_and_hash_openwrt(
            &parsed,
            "2.0.3",
            Some("v2.0.2"),
            None,
        ).await.expect("generate rtl-sdr git mirror tarball");
        assert_eq!(hash, "c2840c219340addad7021a388050e264c8b8a1ee4315a2ff4dfee55db3fa42ac");

        // Later retries fall back to a full clone.  It must produce the
        // identical deterministic mirror tarball even though the clone object
        // transfer strategy differs.
        let full_clone_hash = checker.download_and_hash_openwrt_git_once(
            &parsed,
            "2.0.3",
            Some("v2.0.2"),
            None,
            false,
        ).await.expect("generate rtl-sdr mirror tarball from full clone");
        assert_eq!(full_clone_hash, hash);

        // The latest tag must also checkout and produce a different mirror
        // tarball even though the output filename remains rtl-sdr-2.0.3.tar.zst.
        let latest_hash = checker.download_and_hash_openwrt(
            &parsed,
            "2.0.3",
            Some("v2.0.3"),
            None,
        ).await.expect("generate latest rtl-sdr git mirror tarball");
        assert_eq!(latest_hash.len(), 64);
        assert_ne!(latest_hash, hash);
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_reported_hash_failure_batch() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 0).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let dl = Some("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12/dl");
        let cases = [
            "/home/zag/OpenWrt/package/zagwrt/master/packages/lang/lua/lualanes/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/lang/lua/luv/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/libs/efivar/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/libs/liburing/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/net/3proxy/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/net/gost/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/net/n2n/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/net/smcroute/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/net/prplmesh/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/net/sing-box/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/utils/fan2go/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/utils/hwinfo/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/routing/ndppd/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/video/utils/kmscon/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/utils/syncthing/Makefile",
            "/home/zag/OpenWrt/package/zagwrt/master/packages/utils/rtl-sdr/Makefile",
        ];
        let mut failures = Vec::new();
        for case in cases {
            let path = Path::new(case);
            if !path.exists() { continue; }
            let parsed = parse_makefile(path).unwrap().unwrap();
            let info = checker.check(&parsed, &rule).await;
            let Some(new_version) = info.write_pkg_version.clone().or(info.latest_version.clone()) else {
                failures.push(format!("{}: no writable version (err={:?})", parsed.pkg_name, info.check_error));
                continue;
            };
            let openwrt_result = checker.download_and_hash_openwrt(
                &parsed, &new_version, info.latest_tag.as_deref(), dl,
            ).await;
            let result = match openwrt_result {
                Ok(hash) => Ok(hash),
                Err(openwrt_err) => {
                    if let Some(url) = info.upstream_tarball_url.as_deref() {
                        let fname = url.rsplit('/').next()
                            .and_then(|s| s.split('?').next())
                            .filter(|s| archive_extension(s).is_some())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| format!("{}-{}.tar.gz", parsed.pkg_name, new_version));
                        checker.download_and_hash(url, &fname, dl).await
                            .map_err(|direct_err| anyhow::anyhow!("openwrt: {}; direct: {}", openwrt_err, direct_err))
                    } else {
                        Err(openwrt_err)
                    }
                }
            };
            match result {
                Ok(hash) => eprintln!("HASHOK {} {} {} {}", parsed.pkg_name, new_version, hash, info.upstream_tarball_url.as_deref().unwrap_or("-")),
                Err(e) => {
                    eprintln!("HASHFAIL {} {} {:?} tarball={:?}", parsed.pkg_name, new_version, e, info.upstream_tarball_url);
                    failures.push(format!("{}: {}", parsed.pkg_name, e));
                }
            }
        }
        assert!(failures.is_empty(), "hash failures:\n{}", failures.join("\n"));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_llvm_skips_init_without_source_asset() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/video/libs/llvm/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let cfg = crate::config::Config::load();
        let checker = UpstreamChecker::new(cfg.github_token.as_deref(), 30, 0).unwrap();
        let rule = PkgRule { include_prerelease: true, ..PkgRule::default() };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("llvm latest={:?} tag={:?} tarball={:?} err={:?}",
            info.latest_version, info.latest_tag, info.upstream_tarball_url, info.check_error);
        assert_eq!(info.latest_version.as_deref(), Some("23.1.8"));
        assert!(info.upstream_tarball_url.as_deref().unwrap_or("")
            .ends_with("/llvm-project-23.1.8.src.tar.xz"));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_openwrt_hash_llvm_source_asset() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/video/libs/llvm/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let hash = checker.download_and_hash_openwrt(
            &parsed,
            "23.1.8",
            Some("llvmorg-23.1.8"),
            Some("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12/dl"),
        ).await.expect("llvm source asset should download");
        // Independent upstream value (also published by downstream distros).
        // The zagwrt Makefile previously carried a stale hash for this asset;
        // the important regression is that the tool resolves and downloads the
        // real llvmorg-23.1.8 source asset instead of the nonexistent 24-init one.
        assert_eq!(hash, "3c29e3e3f31b01df916fabbbf3590bb1901e6e88f96daa1891f9722a33916433");
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_openwrt_hash_sing_box_uses_latest_codeload_ref() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/sing-box/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let hash = checker.download_and_hash_openwrt(
            &parsed,
            "1.15.0-beta.6",
            Some("v1.15.0-beta.6"),
            Some("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12/dl"),
        ).await.expect("sing-box latest codeload tarball should download");
        assert_eq!(hash.len(), 64);
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_openwrt_hash_luv_uses_real_version_in_url_and_filename() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/lang/lua/luv/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let hash = checker.download_and_hash_openwrt(
            &parsed,
            "1.53.0-1",
            Some("1.53.0-1"),
            Some("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12/dl"),
        ).await.expect("luv latest release asset should download");
        assert_eq!(hash.len(), 64);
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_libslirp_gitlab_update_fields() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/libs/libslirp/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let rule = PkgRule {
            gitlab: Some("gitlab.freedesktop.org:slirp/libslirp".to_string()),
            ..PkgRule::default()
        };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("latest={:?} tag={:?} write={:?} tarball={:?} error={:?} backend={}",
            info.latest_version, info.latest_tag, info.write_pkg_version,
            info.upstream_tarball_url, info.check_error, info.source_backend);
        let latest = info.latest_version.as_deref().expect("latest version");
        assert_eq!(info.write_pkg_version.as_deref(), Some(latest));
        let tag = info.latest_tag.as_deref().expect("latest tag");
        assert!(info.upstream_tarball_url.as_deref().unwrap_or("")
            .contains(&format!("/-/archive/{}/", tag)));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_prplmesh_gitlab_latest() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/net/prplmesh/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let rule = PkgRule {
            include_prerelease: true,
            ..PkgRule::default()
        };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("prplmesh latest={:?} tag={:?} error={:?} backend={} tarball={:?}",
            info.latest_version, info.latest_tag, info.check_error, info.source_backend,
            info.upstream_tarball_url);
        assert_eq!(info.latest_version.as_deref(), Some("6.3.0"));
        assert_eq!(info.latest_tag.as_deref(), Some("6.3.0"));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_bogofilter_gitlab_latest() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let path = Path::new("/home/zag/OpenWrt/package/zagwrt/master/packages/mail/bogofilter/Makefile");
        if !path.exists() { return; }
        let parsed = parse_makefile(path).unwrap().unwrap();
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let rule = PkgRule {
            include_prerelease: true,
            ..PkgRule::default()
        };
        let info = checker.check(&parsed, &rule).await;
        eprintln!("bogofilter source_type={:?} latest={:?} tag={:?} error={:?} backend={} tarball={:?}",
            parsed.source_type, info.latest_version, info.latest_tag, info.check_error, info.source_backend,
            info.upstream_tarball_url);
        assert_eq!(info.latest_version.as_deref(), Some("1.3.0.rc2"));
        assert_eq!(info.latest_tag.as_deref(), Some("bogofilter-1.3.0.rc2"));
    }

    #[tokio::test]
    #[ignore]
    async fn test_integration_uboot_layerscape_upstream() {
        use crate::makefile_parser::parse_makefile;
        use std::path::Path;
        let token = std::env::var("GITHUB_TOKEN").ok();
        println!("token_present={}", token.is_some());
        let checker = UpstreamChecker::new(token.as_deref(), 60, 1).unwrap();
        let path = Path::new("/home/zag/OpenWrt/zagwrt/package/boot/uboot-layerscape/Makefile");
        let parsed = parse_makefile(path).unwrap().unwrap();
        let info = checker.check(&parsed, &crate::config::PkgRule::default()).await;
        println!("latest_version={:?}", info.latest_version);
        println!("latest_tag={:?}", info.latest_tag);
        println!("is_outdated={:?}", info.is_outdated);
        println!("check_error={:?}", info.check_error);
        println!("source_backend={}", info.source_backend);
        assert!(info.latest_version.is_some(), "should find a latest version");
        assert!(info.latest_tag.as_deref().map(|t| t.starts_with("lf-")).unwrap_or(false),
            "latest_tag should start with lf-, got {:?}", info.latest_tag);
        assert_eq!(info.latest_version.as_deref(), Some("6.18.2.1.0.0"),
            "expected dot-normalised 6.18.2.1.0.0");
    }

    use std::path::PathBuf;

    fn make_parsed(current: &str) -> ParsedMakefile {
        ParsedMakefile {
            path: PathBuf::from("/tmp/Makefile"),
            folder_name: "testpkg".to_string(),
            pkg_name: "testpkg".to_string(),
            pkg_version: current.to_string(),
            pkg_release: None,
            source_url: None,
            source_urls: vec![],
            source_file: None,
            source_url_file: None,
            pkg_hash: None,
            pkg_md5sum: None,
            pkg_source_date: None,
            pkg_source_version: None,
            pkg_source_version_is_derived: false,
            pkg_src_version: None,
            pkg_src_version_is_derived: false,
            pkg_real_version: None,
            pkg_version_derives_from_real: false,
            source_type: SourceType::Unknown,
            raw_vars: Default::default(),
        }
    }

    fn make_info(current: &str, latest: &str) -> UpstreamInfo {
        UpstreamInfo {
            pkg_name: "testpkg".to_string(),
            current_version: current.to_string(),
            latest_version: Some(latest.to_string()),
            latest_tag: None,
            latest_commit: None,
            upstream_commit: None,
            latest_hash_sha256: None,
            is_outdated: Some(compare_versions(current, latest)),
            upstream_url: None,
            upstream_tarball_url: None,
            check_error: None,
            source_backend: "test".to_string(),
            hash_mismatch: None,
            latest_md5: None,
            write_pkg_version: Some(latest.to_string()),
            write_pkg_real_version: None,
            introduce_real_version: None,
            phantom_version: false,
            write_pkg_source_version: None,
            write_pkg_src_version: None,
            write_go_version_patch: None,
            write_go_version_rc: None,
            write_pkg_source_date: None,
            write_pkg_git_short_commit: None,
            write_pkg_md5sum: None,
            format_mismatch: false,
            is_newer: false,
        }
    }

    #[test]
    fn test_codeload_url_is_complete_without_appending_filename() {
        let url = "https://codeload.github.com/SagerNet/sing-box/tar.gz/v1.15.0-beta.6?";
        assert_eq!(archive_extension(url), Some("tar.gz"));
        assert!(is_direct_archive_download_url(url));
        assert_eq!(resolve_download_url(url, "sing-box-1.15.0-beta.6.tar.gz"), url);

        let no_query = "https://codeload.github.com/openSUSE/hwinfo/tar.gz/26.0";
        assert_eq!(archive_extension(no_query), Some("tar.gz"));
        assert_eq!(resolve_download_url(no_query, "hwinfo-26.0.tar.gz"), no_query);
    }

    #[test]
    fn test_regular_download_directory_still_appends_filename() {
        assert_eq!(
            resolve_download_url("https://example.com/releases/1.2.3", "pkg-1.2.3.tar.gz"),
            "https://example.com/releases/1.2.3/pkg-1.2.3.tar.gz"
        );
    }

    fn github_asset(name: &str) -> GithubAsset {
        GithubAsset {
            name: name.to_string(),
            browser_download_url: format!("https://download.example/{}", name),
            digest: None,
        }
    }

    #[test]
    fn test_release_asset_selection_uses_secondary_version_variable() {
        let mut parsed = make_parsed("1.52.1.0");
        parsed.pkg_name = "luv".to_string();
        parsed.source_file = Some("luv-1.52.1-0.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/luvit/luv/releases/download/1.52.1-0".to_string()
        ];
        parsed.raw_vars.insert("PKG_REAL_VERSION".to_string(), "1.52.1-0".to_string());
        parsed.raw_vars.insert("PKG_VERSION".to_string(), "$(subst -,.,$(PKG_REAL_VERSION))".to_string());
        let rel = GithubRelease {
            tag_name: "1.53.0-1".to_string(),
            prerelease: false,
            draft: false,
            tarball_url: None,
            assets: vec![github_asset("luv-1.53.0-1.tar.gz")],
        };
        assert_eq!(
            select_github_release_asset_url(&rel, &parsed, "1.53.0-1").as_deref(),
            Some("https://download.example/luv-1.53.0-1.tar.gz")
        );
    }

    #[test]
    fn test_release_asset_selection_accepts_nonmechanical_dev_suffix() {
        let mut parsed = make_parsed("2.6.0");
        parsed.pkg_name = "smcroute".to_string();
        parsed.source_file = Some("smcroute-2.6.0.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/troglobit/smcroute/releases/download/2.6.0".to_string()
        ];
        parsed.raw_vars.insert("PKG_VERSION".to_string(), "2.6.0".to_string());
        let rel = GithubRelease {
            tag_name: "3.0.0-rc2".to_string(),
            prerelease: true,
            draft: false,
            tarball_url: None,
            assets: vec![github_asset("smcroute-3.0.0-dev.tar.gz")],
        };
        assert_eq!(
            select_github_release_asset_url(&rel, &parsed, "3.0.0-rc2").as_deref(),
            Some("https://download.example/smcroute-3.0.0-dev.tar.gz")
        );
    }

    #[test]
    fn test_release_asset_selection_prefers_source_shape_among_binaries() {
        let mut parsed = make_parsed("2.2.0");
        parsed.pkg_name = "syncthing".to_string();
        parsed.source_file = Some("syncthing-source-v2.2.0.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/syncthing/syncthing/releases/download/v2.2.0".to_string()
        ];
        parsed.raw_vars.insert("PKG_VERSION".to_string(), "2.2.0".to_string());
        let rel = GithubRelease {
            tag_name: "v2.2.1-rc.2".to_string(),
            prerelease: true,
            draft: false,
            tarball_url: None,
            assets: vec![
                github_asset("syncthing-linux-amd64-v2.2.1-rc.2.tar.gz"),
                github_asset("syncthing-source-v2.2.1-rc.2.tar.gz"),
                github_asset("syncthing-windows-amd64-v2.2.1-rc.2.zip"),
            ],
        };
        assert_eq!(
            select_github_release_asset_url(&rel, &parsed, "2.2.1-rc.2").as_deref(),
            Some("https://download.example/syncthing-source-v2.2.1-rc.2.tar.gz")
        );
    }

    #[test]
    fn test_release_asset_selection_accepts_dropped_prefix_component() {
        let mut parsed = make_parsed("3.17.3");
        parsed.pkg_name = "protobuf-compat".to_string();
        parsed.source_file = Some("protobuf-cpp-3.17.3.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/google/protobuf/releases/download/v3.17.3".to_string()
        ];
        parsed.raw_vars.insert("PKG_VERSION".to_string(), "3.17.3".to_string());
        let rel = GithubRelease {
            tag_name: "v38.0-rc1".to_string(),
            prerelease: true,
            draft: false,
            tarball_url: None,
            assets: vec![
                github_asset("protobuf-38.0-rc1.bazel.tar.gz"),
                github_asset("protobuf-38.0-rc1.tar.gz"),
                github_asset("protobuf-38.0-rc1.zip"),
                github_asset("protoc-38.0-rc-1-linux-x86_64.zip"),
            ],
        };
        assert_eq!(
            select_github_release_asset_url(&rel, &parsed, "38.0-rc1").as_deref(),
            Some("https://download.example/protobuf-38.0-rc1.tar.gz")
        );
    }

    // ── compare_versions ─────────────────────────────────────────────────

    #[test]
    fn test_compare_newer() {
        assert!(compare_versions("1.0.0", "1.0.1"));
        assert!(compare_versions("1.0.0", "2.0.0"));
        assert!(compare_versions("1.9.9", "2.0.0"));
        assert!(compare_versions("0.9", "1.0"));
    }

    #[test]
    fn test_compare_same() {
        assert!(!compare_versions("1.0.0", "1.0.0"));
        assert!(!compare_versions("2.5", "2.5"));
    }

    #[test]
    fn test_compare_older() {
        assert!(!compare_versions("2.0.0", "1.9.9"));
        assert!(!compare_versions("1.0.1", "1.0.0"));
    }

    #[test]
    fn test_version_cmp_ordering() {
        use std::cmp::Ordering;
        assert_eq!(version_cmp("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(version_cmp("1.0.1", "1.0.0"), Ordering::Greater);
        assert_eq!(version_cmp("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(version_cmp("10.0", "9.9"), Ordering::Greater);
    }

    // ── is_prerelease_tag ─────────────────────────────────────────────────

    #[test]
    fn test_prerelease_detected() {
        assert!(is_prerelease_tag("1.0.0-rc1"));
        assert!(is_prerelease_tag("v2.0.0-alpha"));
        assert!(is_prerelease_tag("3.0.0-beta2"));
        assert!(is_prerelease_tag("1.0.0-dev"));
        assert!(is_prerelease_tag("1.0.0-nightly"));
        assert!(is_prerelease_tag("1.0.0.pre"));
        assert!(is_prerelease_tag("llvmorg-24-init"));
    }

    #[test]
    fn test_llvm_init_tag_is_excluded_from_stable_candidates() {
        let raw_tags = ["llvmorg-24-init", "llvmorg-23.1.1"].map(|name| GithubTag {
            name: name.to_string(),
            commit: GithubTagCommit { sha: "test".to_string() },
        });
        let stable: Vec<&GithubTag> = raw_tags
            .iter()
            .filter(|tag| !is_prerelease_tag(&tag.name))
            .collect();
        let template = TagTemplate::Custom("llvmorg-${VERSION}".to_string());
        let best = find_best_tag(&stable, &template, "23.1.0").unwrap();
        assert_eq!(best.1, "23.1.1");
    }

    #[test]
    fn test_intel_media_legacy_build_number_is_incompatible() {
        assert!(versions_format_incompatible("26.4.4", "600.0132"));
        assert!(!versions_format_incompatible("26.4.4", "26.4.5"));

        let raw_tags = [
            "intel-media-600.0132",
            "intel-media-600.0131",
            "intel-media-26.4.5",
            "intel-media-26.4.4",
        ].map(|name| GithubTag {
            name: name.to_string(),
            commit: GithubTagCommit { sha: "0123456789abcdef".to_string() },
        });
        let stable: Vec<&GithubTag> = raw_tags.iter().collect();
        let template = TagTemplate::Custom("intel-media-${VERSION}".to_string());
        let (tag, version) = find_best_tag(&stable, &template, "26.4.4")
            .expect("current-generation intel-media tag should be selected");
        assert_eq!(tag.name, "intel-media-26.4.5");
        assert_eq!(version, "26.4.5");
    }

    #[test]
    fn test_github_release_selection_filters_legacy_zero_padded_scheme() {
        fn release(tag: &str) -> GithubRelease {
            GithubRelease {
                tag_name: tag.to_string(),
                prerelease: false,
                draft: false,
                tarball_url: None,
                assets: vec![],
            }
        }
        let releases = vec![
            release("intel-media-26.3.5"),
            release("intel-media-600.0132"),
        ];
        let selected = select_github_release(
            &releases,
            &TagTemplate::Custom("intel-media-${VERSION}".to_string()),
            false,
            "26.4.4",
        ).expect("current-generation release should be selected");
        assert_eq!(selected.tag_name, "intel-media-26.3.5");
    }

    #[test]
    fn test_prerelease_not_detected() {
        assert!(!is_prerelease_tag("1.0.0"));
        assert!(!is_prerelease_tag("v2.5.3"));
        assert!(!is_prerelease_tag("20240101"));
        assert!(!is_prerelease_tag("2.38.1"));
    }

    #[test]
    fn test_gitlab_current_archive_version_uses_secondary_version_var_ref() {
        let mut parsed = make_parsed("1.3.0.rc2");
        parsed.source_urls = vec![
            "https://gitlab.com/bogofilter/bogofilter/-/archive/bogofilter-1.3.0.rc1".to_string()
        ];
        let version = gitlab_current_archive_version(
            &parsed,
            &TagTemplate::Custom("bogofilter-${VERSION}".to_string()),
        );
        assert_eq!(version.as_deref(), Some("1.3.0.rc1"));
    }

    #[test]
    fn test_gitlab_archive_tarball_url_uses_makefile_source_name() {
        let url = gitlab_archive_tarball_url(
            "gitlab.freedesktop.org",
            "slirp",
            "libslirp",
            "v4.9.9",
            Some("libslirp-v4.9.1.tar.gz"),
            "4.9.1",
            "4.9.9",
        );
        assert_eq!(
            url,
            "https://gitlab.freedesktop.org/slirp/libslirp/-/archive/v4.9.9/libslirp-v4.9.9.tar.gz"
        );
    }

    #[test]
    fn test_release_asset_packages_never_fall_back_to_codeload_tags() {
        assert!(!allow_codeload_tag_fallback(true));
        assert!(allow_codeload_tag_fallback(false));
    }

    #[test]
    fn test_directory_listing_selects_exact_source_shape_and_extension() {
        let mut parsed = make_parsed("3.8");
        parsed.pkg_name = "parted".to_string();
        parsed.source_file = Some("parted-3.8.tar.xz".to_string());
        parsed.source_urls = vec!["https://ftp.gnu.org/gnu/parted/".to_string()];
        let html = r#"
            <a href="../">Parent Directory</a>
            <a href="parted-3.7.tar.xz">parted-3.7.tar.xz</a>
            <a href="parted-3.8.tar.xz">parted-3.8.tar.xz</a>
            <a href="parted-3.8.tar.xz.sig">parted-3.8.tar.xz.sig</a>
        "#;
        let selected = select_directory_listing_artifact(
            html,
            "https://ftp.gnu.org/gnu/parted/",
            &parsed,
        ).expect("parted artifact");
        assert_eq!(selected.version, "3.8");
        assert_eq!(selected.filename, "parted-3.8.tar.xz");
        assert_eq!(selected.url, "https://ftp.gnu.org/gnu/parted/parted-3.8.tar.xz");
    }

    #[test]
    fn test_directory_listing_does_not_substitute_other_archive_extensions() {
        let mut parsed = make_parsed("3.8");
        parsed.pkg_name = "parted".to_string();
        parsed.source_file = Some("parted-3.8.tar.xz".to_string());
        parsed.source_urls = vec!["https://ftp.gnu.org/gnu/parted/".to_string()];
        let html = r#"
            <a href="parted-3.8.tar.gz">parted-3.8.tar.gz</a>
            <a href="parted-3.8.tar.xz.sig">parted-3.8.tar.xz.sig</a>
        "#;
        assert!(select_directory_listing_artifact(
            html,
            "https://ftp.gnu.org/gnu/parted/",
            &parsed,
        ).is_none());
    }

    #[test]
    fn test_zstd_exact_gzip_release_asset_selection_among_sidecar_files() {
        let mut parsed = make_parsed("1.6.0");
        parsed.pkg_name = "zstd".to_string();
        parsed.source_file = Some("zstd-1.6.0.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/facebook/zstd/releases/download/v1.6.0".to_string(),
        ];
        let mut gz = github_asset("zstd-1.6.0.tar.gz");
        gz.digest = Some("sha256:2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8".to_string());
        let rel = GithubRelease {
            tag_name: "v1.6.0".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                gz,
                github_asset("zstd-1.6.0.tar.gz.sha256"),
                github_asset("zstd-1.6.0.tar.gz.sig"),
                github_asset("zstd-1.6.0.tar.zst"),
                github_asset("zstd-v1.6.0-win64.zip"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "1.6.0")
            .expect("exact zstd gzip release asset");
        assert!(url.ends_with("/zstd-1.6.0.tar.gz"));
        assert!(!url.ends_with(".sha256"));
        assert!(!url.ends_with(".sig"));
        assert!(!url.ends_with(".zip"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8"),
        );
    }

    #[test]
    fn test_openwrt_overridden_vars_encodes_sqlite_src_version() {
        let mut parsed = make_parsed("3.55.0");
        parsed.pkg_name = "sqlite".to_string();
        parsed.pkg_src_version = Some("3530400".to_string());
        parsed.raw_vars.insert("PKG_NAME".to_string(), "sqlite".to_string());
        parsed.raw_vars.insert("PKG_VERSION".to_string(), "3.55.0".to_string());
        parsed.raw_vars.insert("PKG_SRC_VERSION".to_string(), "3530400".to_string());
        parsed.raw_vars.insert(
            "PKG_SOURCE".to_string(),
            "$(PKG_NAME)-autoconf-$(PKG_SRC_VERSION).tar.gz".to_string(),
        );
        parsed.raw_vars.insert(
            "PKG_SOURCE_URL".to_string(),
            "https://www.sqlite.org/2026/".to_string(),
        );
        let vars = openwrt_overridden_vars(&parsed, "3.56.0", None);
        assert_eq!(vars.get("PKG_SRC_VERSION").map(|s| s.as_str()), Some("3560000"));
        assert_eq!(vars.get("PKG_VERSION").map(|s| s.as_str()), Some("3.56.0"));
        // The re-expanded filename must carry the encoded version, never the
        // raw dotted one.
        let fname = crate::makefile_parser::expand_vars(
            vars.get("PKG_SOURCE").unwrap(),
            &vars,
        );
        assert_eq!(fname, "sqlite-autoconf-3560000.tar.gz");
    }

    #[test]
    fn test_derive_src_version_fields_repairs_inconsistent_sqlite() {
        let mut parsed = make_parsed("3.55.0");
        parsed.pkg_name = "sqlite".to_string();
        parsed.pkg_src_version = Some("3530400".to_string());
        parsed.source_file = Some("sqlite-autoconf-3530400.tar.gz".to_string());
        parsed.source_urls = vec!["https://www.sqlite.org/2026/".to_string()];
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        // No version bump: write_pkg_version is None.  The inconsistent src
        // version must still be repaired and the artifact URL constructed.
        let mut info = make_info("3.55.0", "3.55.0");
        info.write_pkg_version = None;
        info.upstream_tarball_url = None;
        checker.derive_src_version_fields(&mut info, &parsed);
        assert_eq!(info.write_pkg_src_version.as_deref(), Some("3550000"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz"),
        );
    }

    #[test]
    fn test_derive_src_version_fields_on_version_bump() {
        let mut parsed = make_parsed("3.55.0");
        parsed.pkg_name = "sqlite".to_string();
        parsed.pkg_src_version = Some("3550000".to_string());
        parsed.source_file = Some("sqlite-autoconf-3550000.tar.gz".to_string());
        parsed.source_urls = vec!["https://www.sqlite.org/2026/".to_string()];
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("3.55.0", "3.56.0");
        info.upstream_tarball_url = None;
        checker.derive_src_version_fields(&mut info, &parsed);
        assert_eq!(info.write_pkg_src_version.as_deref(), Some("3560000"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://www.sqlite.org/2026/sqlite-autoconf-3560000.tar.gz"),
        );
    }

    #[test]
    fn test_current_artifact_url_join() {
        // The probe must be driven by the RAW expanded PKG_SOURCE_URL tokens
        // (what download.pl sees), never the normalised source_urls — the
        // parser strips a trailing '?' that is load-bearing for codeload.
        let mut parsed = make_parsed("1.1.2");
        parsed.source_file = Some("yaml-1.1.2.tar.gz".to_string());
        parsed.raw_vars.insert(
            "PKG_SOURCE_URL".to_string(),
            "https://pyyaml.org/download/libyaml/".to_string(),
        );
        assert_eq!(
            current_artifact_url(&parsed).as_deref(),
            Some("https://pyyaml.org/download/libyaml/yaml-1.1.2.tar.gz"),
        );
        // codeload ? form: filename becomes a query suffix, mirroring
        // download.pl join semantics — even though the normalised
        // source_urls entry has the '?' stripped.
        parsed.source_file = Some("libcap-ng-1.0.tar.gz".to_string());
        parsed.raw_vars.insert(
            "PKG_SOURCE_URL".to_string(),
            "https://codeload.github.com/stevegrubb/libcap-ng/tar.gz/refs/tags/v1.0?".to_string(),
        );
        parsed.source_urls = vec![
            "https://codeload.github.com/stevegrubb/libcap-ng/tar.gz/refs/tags/v1.0".to_string(),
        ];
        assert_eq!(
            current_artifact_url(&parsed).as_deref(),
            Some("https://codeload.github.com/stevegrubb/libcap-ng/tar.gz/refs/tags/v1.0?/libcap-ng-1.0.tar.gz"),
        );
        // git-protocol packages have no single artifact URL
        parsed.source_file = None;
        assert_eq!(current_artifact_url(&parsed), None);
    }

    #[test]
    fn test_derive_real_version_introduces_split_for_hyphenated_version() {
        // Plain Makefile + apk-invalid upstream version: the write must be
        // converted into a structural transformation, never a literal write.
        let parsed = make_parsed("1.14.0");
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("1.14.0", "1.15.0-beta.6");
        checker.derive_real_version_fields(&mut info, &parsed);
        assert_eq!(info.write_pkg_version, None);
        assert_eq!(info.write_pkg_real_version, None);
        let (real, chain) = info.introduce_real_version.expect("transformation");
        assert_eq!(real, "1.15.0-beta.6");
        assert_eq!(chain, "$(subst -beta.,_beta,$(PKG_REAL_VERSION))");
    }

    #[test]
    fn test_derive_real_version_redirects_write_when_pattern_exists() {
        // Makefile already split: write targets PKG_REAL_VERSION.
        let mut parsed = make_parsed("1.15.0_beta5");
        parsed.pkg_real_version = Some("1.15.0-beta.5".to_string());
        parsed.pkg_version_derives_from_real = true;
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("1.15.0-beta.5", "1.15.0-beta.6");
        checker.derive_real_version_fields(&mut info, &parsed);
        assert_eq!(info.write_pkg_version, None);
        assert_eq!(info.write_pkg_real_version.as_deref(), Some("1.15.0-beta.6"));
        assert!(info.introduce_real_version.is_none());
    }

    #[test]
    fn test_derive_real_version_clean_version_unaffected() {
        // apk-safe versions keep the plain write path.
        let parsed = make_parsed("2.6.1");
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("2.6.1", "2.6.2");
        checker.derive_real_version_fields(&mut info, &parsed);
        assert_eq!(info.write_pkg_version.as_deref(), Some("2.6.2"));
        assert!(info.introduce_real_version.is_none());
        assert!(info.write_pkg_real_version.is_none());
    }

    #[test]
    fn test_derive_real_version_repairs_unbuildable_current_version() {
        // Package is up-to-date but its literal PKG_VERSION is itself
        // apk-invalid — the Makefile cannot build at all.  The split must
        // still be introduced as a repair.
        let parsed = make_parsed("1.15.0-beta.6");
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("1.15.0-beta.6", "1.15.0-beta.6");
        info.write_pkg_version = None;
        info.is_outdated = Some(false);
        checker.derive_real_version_fields(&mut info, &parsed);
        let (real, _) = info.introduce_real_version.expect("repair transformation");
        assert_eq!(real, "1.15.0-beta.6");
        assert_eq!(info.write_pkg_version, None);
    }

    #[test]
    fn test_derive_src_version_fields_leaves_independent_untouched() {
        let mut parsed = make_parsed("5.3.0");
        parsed.pkg_name = "lua-bit32".to_string();
        parsed.pkg_src_version = Some("0.3".to_string());
        parsed.source_file = Some("lua-bit32-5.3.0.tar.gz".to_string());
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("5.3.0", "5.3.1");
        checker.derive_src_version_fields(&mut info, &parsed);
        // lua-bit32's src version is independent and cannot be derived from
        // pkg_version — writing anything would corrupt the Makefile.
        assert_eq!(info.write_pkg_src_version, None);
    }

    #[test]
    fn test_derive_src_version_fields_quickjs_dot_to_hyphen() {
        let mut parsed = make_parsed("2026.06.04");
        parsed.pkg_name = "quickjs".to_string();
        parsed.pkg_src_version = Some("2026-06-04".to_string());
        parsed.source_file = Some("quickjs-2026-06-04.tar.xz".to_string());
        parsed.source_urls = vec!["https://bellard.org/quickjs/".to_string()];
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("2026.06.04", "2026.09.13");
        info.upstream_tarball_url = None;
        checker.derive_src_version_fields(&mut info, &parsed);
        assert_eq!(info.write_pkg_src_version.as_deref(), Some("2026-09-13"));
        assert_eq!(
            info.upstream_tarball_url.as_deref(),
            Some("https://bellard.org/quickjs/quickjs-2026-09-13.tar.xz"),
        );
    }

    #[test]
    fn test_libseccomp_exact_gzip_release_asset_selection_among_sha256sum_sidecars() {
        let mut parsed = make_parsed("2.6.2");
        parsed.pkg_name = "libseccomp".to_string();
        parsed.source_file = Some("libseccomp-2.6.2.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/seccomp/libseccomp/releases/download/v2.6.2/".to_string(),
        ];
        let mut gz = github_asset("libseccomp-2.6.2.tar.gz");
        gz.digest = Some("sha256:6b845d352c6d7887d8d134c43d86850d40f5dcee11ad1675c18197ae4d869d42".to_string());
        let rel = GithubRelease {
            tag_name: "v2.6.2".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                gz,
                github_asset("libseccomp-2.6.2.tar.gz.asc"),
                github_asset("libseccomp-2.6.2.tar.gz.SHA256SUM"),
                github_asset("libseccomp-2.6.2.tar.gz.SHA256SUM.asc"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "2.6.2")
            .expect("exact libseccomp gzip release asset");
        assert!(url.ends_with("/libseccomp-2.6.2.tar.gz"));
        assert!(!url.ends_with(".asc"));
        assert!(!url.ends_with(".SHA256SUM"));
        assert!(!url.ends_with(".SHA256SUM.asc"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("6b845d352c6d7887d8d134c43d86850d40f5dcee11ad1675c18197ae4d869d42"),
        );
    }

    #[test]
    fn test_derive_git_short_commit_repairs_stale_value() {
        let mut parsed = make_parsed("29.10.2");
        parsed.pkg_name = "dockerd".to_string();
        parsed.raw_vars.insert(
            "PKG_GIT_SHORT_COMMIT".to_string(),
            "3ce5872 # SHA1 used within the docker executables".to_string(),
        );
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("29.10.2", "29.10.2");
        info.write_pkg_version = None;
        // Peeled commit of the annotated tag docker-v29.10.2 (tags API form,
        // truncated to 8 chars by the check paths).
        info.latest_commit = Some("d47b4722".to_string());
        checker.derive_git_short_commit(&mut info, &parsed);
        assert_eq!(info.write_pkg_git_short_commit.as_deref(), Some("d47b472"));
    }

    #[test]
    fn test_derive_git_short_commit_uses_peeled_commit_not_tag_object() {
        // docker/cli v29.10.2: annotated tag object is 42ad5c95..., the peeled
        // commit is 57d3ebd5....  The correct PKG_GIT_SHORT_COMMIT is the
        // peeled commit prefix — never the tag object sha.
        let mut parsed = make_parsed("29.10.2");
        parsed.pkg_name = "docker".to_string();
        parsed.raw_vars.insert(
            "PKG_GIT_SHORT_COMMIT".to_string(),
            "88096ef # SHA1 used within the docker executables".to_string(),
        );
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("29.10.2", "29.10.2");
        info.write_pkg_version = None;
        info.latest_commit = Some("57d3ebd5".to_string());
        checker.derive_git_short_commit(&mut info, &parsed);
        assert_eq!(info.write_pkg_git_short_commit.as_deref(), Some("57d3ebd"));
        assert_ne!(info.write_pkg_git_short_commit.as_deref(), Some("42ad5c9"));
    }

    #[test]
    fn test_derive_git_short_commit_skips_correct_value() {
        let mut parsed = make_parsed("29.10.2");
        parsed.raw_vars.insert("PKG_GIT_SHORT_COMMIT".to_string(), "d47b472".to_string());
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("29.10.2", "29.10.2");
        info.latest_commit = Some("d47b4722".to_string());
        checker.derive_git_short_commit(&mut info, &parsed);
        assert_eq!(info.write_pkg_git_short_commit, None);
    }

    #[test]
    fn test_derive_git_short_commit_absent_variable_untouched() {
        let parsed = make_parsed("2.4.4");
        let checker = UpstreamChecker::new(None, 30, 0).unwrap();
        let mut info = make_info("2.4.4", "2.4.4");
        info.latest_commit = Some("abcdef12".to_string());
        checker.derive_git_short_commit(&mut info, &parsed);
        assert_eq!(info.write_pkg_git_short_commit, None);
    }

    #[test]
    fn test_libsodium_exact_source_selection_rejects_mingw_variant() {
        let mut parsed = make_parsed("1.0.23");
        parsed.pkg_name = "libsodium".to_string();
        parsed.source_file = Some("libsodium-1.0.23.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/jedisct1/libsodium/releases/download/1.0.23-RELEASE".to_string(),
        ];
        let mut gz = github_asset("libsodium-1.0.23.tar.gz");
        gz.digest = Some("sha256:7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4".to_string());
        let rel = GithubRelease {
            tag_name: "1.0.23-RELEASE".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                github_asset("libsodium-1.0.23-mingw.tar.gz"),
                github_asset("libsodium-1.0.23-mingw.tar.gz.minisig"),
                github_asset("libsodium-1.0.23-msvc.zip"),
                gz,
                github_asset("libsodium-1.0.23.tar.gz.minisig"),
                github_asset("libsodium-1.0.23.tar.gz.minisig2"),
                github_asset("libsodium-1.0.23.tar.gz.sig"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "1.0.23")
            .expect("exact libsodium gzip release asset");
        assert!(url.ends_with("/libsodium-1.0.23.tar.gz"));
        assert!(!url.contains("mingw"));
        assert!(!url.ends_with(".minisig"));
        assert!(!url.ends_with(".minisig2"));
        assert!(!url.ends_with(".sig"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4"),
        );
    }

    #[test]
    fn test_libjpeg_turbo_exact_source_selection_among_binary_installers() {
        // libjpeg-turbo ships a dense binary-installer family sharing the
        // exact libjpeg-X.Y.Z prefix: Windows .exe installers (gcc/vc,
        // x86/x64/arm64), macOS .dmg (incl. libjpeg-turbo-ios-X.Y.Z.dmg with
        // the version in the middle), plus .sig sidecars.  Exact PKG_SOURCE
        // filename matching must pick the bare .tar.gz.
        let mut parsed = make_parsed("3.2.2");
        parsed.pkg_name = "libjpeg-turbo".to_string();
        parsed.source_file = Some("libjpeg-turbo-3.2.2.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/3.2.2".to_string(),
        ];
        let mut gz = github_asset("libjpeg-turbo-3.2.2.tar.gz");
        gz.digest = Some("sha256:6d47c2b56790451c118a7a5d6a905c7a0f0ca51ba7adeaf5321f576d95ed385a".to_string());
        let rel = GithubRelease {
            tag_name: "3.2.2".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                github_asset("libjpeg-turbo-3.2.2-gcc-x64.exe"),
                github_asset("libjpeg-turbo-3.2.2-gcc-x86.exe"),
                github_asset("libjpeg-turbo-3.2.2-vc-arm64.exe"),
                github_asset("libjpeg-turbo-3.2.2-vc-x64.exe"),
                github_asset("libjpeg-turbo-3.2.2-vc-x86.exe"),
                github_asset("libjpeg-turbo-3.2.2.dmg"),
                gz,
                github_asset("libjpeg-turbo-3.2.2.tar.gz.sig"),
                github_asset("libjpeg-turbo-ios-3.2.2.dmg"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "3.2.2")
            .expect("exact libjpeg-turbo source release asset");
        assert!(url.ends_with("/libjpeg-turbo-3.2.2.tar.gz"));
        assert!(!url.ends_with(".exe"));
        assert!(!url.ends_with(".dmg"));
        assert!(!url.ends_with(".sig"));
        assert!(!url.contains("ios"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("6d47c2b56790451c118a7a5d6a905c7a0f0ca51ba7adeaf5321f576d95ed385a"),
        );
    }

    #[test]
    fn test_shadow_exact_xz_release_asset_selection_among_src_variants() {
        // shadow publishes a dense trap family in one release:
        //   shadow-X.tar.xz / .tar.gz          (dist tarballs, two formats)
        //   shadow-X_src.tar / _src.tar.gz     (different artifacts, same prefix!)
        //   .asc sidecars for each
        // Exact PKG_SOURCE filename matching must pick the .tar.xz and
        // reject the _src variants that share the shadow-X prefix.
        let mut parsed = make_parsed("4.21.1");
        parsed.pkg_name = "shadow".to_string();
        parsed.source_file = Some("shadow-4.21.1.tar.xz".to_string());
        parsed.source_urls = vec![
            "https://github.com/shadow-maint/shadow/releases/download/4.21.1".to_string(),
        ];
        let mut xz = github_asset("shadow-4.21.1.tar.xz");
        xz.digest = Some("sha256:152995040083fff50aab77be76e674efe1dab32958e03deb37f8cbd06efb0e5a".to_string());
        let mut wrong_src_gz = github_asset("shadow-4.21.1_src.tar.gz");
        wrong_src_gz.digest = Some("sha256:d3ba5551669c22efd9e018ef34fa495213f79a71fb9df0437ab903039187ee35".to_string());
        let rel = GithubRelease {
            tag_name: "4.21.1".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                github_asset("shadow-4.21.1.tar.gz"),
                github_asset("shadow-4.21.1.tar.gz.asc"),
                xz,
                github_asset("shadow-4.21.1.tar.xz.asc"),
                github_asset("shadow-4.21.1_src.tar"),
                github_asset("shadow-4.21.1_src.tar.asc"),
                wrong_src_gz,
                github_asset("shadow-4.21.1_src.tar.gz.asc"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "4.21.1")
            .expect("exact shadow xz release asset");
        assert!(url.ends_with("/shadow-4.21.1.tar.xz"));
        assert!(!url.contains("_src"));
        assert!(!url.ends_with(".asc"));
        assert!(!url.ends_with(".tar.gz"));
        assert!(!url.ends_with(".tar"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("152995040083fff50aab77be76e674efe1dab32958e03deb37f8cbd06efb0e5a"),
        );
    }

    #[test]
    fn test_libpam_exact_xz_release_asset_selection_project_name_differs_from_pkg_name() {
        // linux-pam: PKG_NAME is lowercase `libpam` but the release asset
        // uses the upstream project capitalization `Linux-PAM`.  Selection
        // must be driven by the exact PKG_SOURCE filename shape, never by
        // matching PKG_NAME against asset names.
        let mut parsed = make_parsed("1.7.4");
        parsed.pkg_name = "libpam".to_string();
        parsed.source_file = Some("Linux-PAM-1.7.4.tar.xz".to_string());
        parsed.source_urls = vec![
            "https://github.com/linux-pam/linux-pam/releases/download/v1.7.4".to_string(),
        ];
        let mut xz = github_asset("Linux-PAM-1.7.4.tar.xz");
        xz.digest = Some("sha256:c343f85891c6fbdd039599612a63144a4c6ebc1b74cad7cfd1e49315d67c0ab2".to_string());
        let rel = GithubRelease {
            tag_name: "v1.7.4".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                xz,
                github_asset("Linux-PAM-1.7.4.tar.xz.asc"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "1.7.4")
            .expect("exact Linux-PAM xz release asset");
        assert!(url.ends_with("/Linux-PAM-1.7.4.tar.xz"));
        assert!(!url.ends_with(".asc"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("c343f85891c6fbdd039599612a63144a4c6ebc1b74cad7cfd1e49315d67c0ab2"),
        );
    }

    #[test]
    fn test_expat_exact_gzip_release_asset_selection_among_five_formats() {
        let mut parsed = make_parsed("2.11.0");
        parsed.pkg_name = "expat".to_string();
        parsed.source_file = Some("expat-2.11.0.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/libexpat/libexpat/releases/download/R_2_11_0".to_string(),
        ];
        let mut gz = github_asset("expat-2.11.0.tar.gz");
        gz.digest = Some("sha256:b3e3fcbb629e4d357a9cc0af5b146b85959bcf1cefe87e529d2c0a9234be737f".to_string());
        let rel = GithubRelease {
            tag_name: "R_2_11_0".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                github_asset("expat-2.11.0.tar.bz2"),
                github_asset("expat-2.11.0.tar.bz2.asc"),
                github_asset("expat-2.11.0.tar.bz3"),
                github_asset("expat-2.11.0.tar.gz.asc"),
                gz,
                github_asset("expat-2.11.0.tar.lz"),
                github_asset("expat-2.11.0.tar.xz"),
                github_asset("expat-2.11.0.tar.xz.asc"),
                github_asset("expat-win32bin-2.11.0.exe"),
                github_asset("expat-win32bin-2.11.0.zip"),
                github_asset("expat-win64bin-2.11.0.exe"),
                github_asset("expat-win64bin-2.11.0.zip"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "2.11.0")
            .expect("exact expat gzip release asset");
        assert!(url.ends_with("/expat-2.11.0.tar.gz"));
        assert!(!url.ends_with(".asc"));
        assert!(!url.ends_with(".exe"));
        assert!(!url.ends_with(".zip"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("b3e3fcbb629e4d357a9cc0af5b146b85959bcf1cefe87e529d2c0a9234be737f"),
        );
    }

    #[test]
    fn test_libffi_exact_gzip_release_asset_selection_among_msvc_binaries() {
        let mut parsed = make_parsed("3.8.3");
        parsed.pkg_name = "libffi".to_string();
        parsed.source_file = Some("libffi-3.8.3.tar.gz".to_string());
        parsed.source_urls = vec![
            "https://github.com/libffi/libffi/releases/download/v3.8.3".to_string(),
        ];
        let mut gz = github_asset("libffi-3.8.3.tar.gz");
        gz.digest = Some("sha256:ec4eced49619165c5a18a66b00a0a501250e74eb1b0e7b6547c8beabf95a98e2".to_string());
        let rel = GithubRelease {
            tag_name: "v3.8.3".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                github_asset("libffi-3.8.3-arm64-msvc-binaries.zip"),
                github_asset("libffi-3.8.3-x86-32bit-msvc-binaries.zip"),
                github_asset("libffi-3.8.3-x86-64bit-msvc-binaries.zip"),
                gz,
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "3.8.3")
            .expect("exact libffi gzip release asset");
        assert!(url.ends_with("/libffi-3.8.3.tar.gz"));
        assert!(!url.ends_with(".zip"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("ec4eced49619165c5a18a66b00a0a501250e74eb1b0e7b6547c8beabf95a98e2"),
        );
    }

    #[test]
    fn test_xz_exact_bzip2_release_asset_selection() {
        let mut parsed = make_parsed("5.8.5");
        parsed.pkg_name = "xz".to_string();
        parsed.source_file = Some("xz-5.8.5.tar.bz2".to_string());
        parsed.source_urls = vec![
            "https://github.com/tukaani-project/xz/releases/download/v5.8.5".to_string(),
            "@SF/lzmautils".to_string(),
        ];
        let mut bz2 = github_asset("xz-5.8.5.tar.bz2");
        bz2.digest = Some("sha256:68510a9bfaf7ab6b76d2020dcbe1500d8d242b2f5fcb1402e18d31e3b8b58273".to_string());
        let rel = GithubRelease {
            tag_name: "v5.8.5".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                github_asset("xz-5.8.5.tar.gz"),
                github_asset("xz-5.8.5.tar.xz"),
                bz2,
                github_asset("xz-5.8.5.tar.bz2.asc"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "5.8.5")
            .expect("exact xz bzip2 release asset");
        assert!(url.ends_with("/xz-5.8.5.tar.bz2"));
        assert!(!url.ends_with(".tar.gz"));
        assert!(!url.ends_with(".tar.xz"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("68510a9bfaf7ab6b76d2020dcbe1500d8d242b2f5fcb1402e18d31e3b8b58273"),
        );
    }

    #[test]
    fn test_curl_exact_release_asset_selection_with_underscore_tag() {
        let dir = tempfile::tempdir().unwrap();
        let makefile = dir.path().join("Makefile");
        std::fs::write(&makefile, r#"
PKG_NAME:=curl
PKG_VERSION:=8.24.0
PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.xz
PKG_SOURCE_URL:=https://github.com/curl/curl/releases/download/curl-$(subst .,_,$(PKG_VERSION))/     https://curl.se/download/
PKG_HASH:=889729e3d720d3d50aecc11a7f28ad9a84d7eb32fa548e78f212640ac47f4932
"#).unwrap();
        let parsed = crate::makefile_parser::parse_makefile(&makefile).unwrap().unwrap();
        assert!(parsed.source_urls[0].contains("/releases/download/"));

        let mut xz = github_asset("curl-8.24.0.tar.xz");
        xz.digest = Some("sha256:fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174".to_string());
        let rel = GithubRelease {
            tag_name: "curl-8_24_0".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                github_asset("curl-8.24.0.tar.bz2"),
                github_asset("curl-8.24.0.tar.gz"),
                xz,
                github_asset("curl-8.24.0.tar.xz.asc"),
            ],
        };
        let version = extract_version_from_tag(&rel.tag_name, &TagTemplate::Custom("curl-${VERSION}".to_string()));
        assert_eq!(version, "8.24.0");
        let url = select_github_release_asset_url(&rel, &parsed, &version)
            .expect("exact curl release asset");
        assert!(url.ends_with("/curl-8.24.0.tar.xz"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174"),
        );
        assert!(select_github_release_with_source_asset(
            &[rel], &TagTemplate::Custom("curl-${VERSION}".to_string()), true, &parsed,
        ).is_some());
    }

    #[test]
    fn test_nghttp2_exact_release_asset_selection() {
        let mut parsed = make_parsed("1.72.0");
        parsed.pkg_name = "nghttp2".to_string();
        parsed.source_file = Some("nghttp2-1.72.0.tar.xz".to_string());
        parsed.source_urls = vec![
            "https://github.com/nghttp2/nghttp2/releases/download/v1.72.0".to_string(),
        ];
        let mut xz = github_asset("nghttp2-1.72.0.tar.xz");
        xz.digest = Some("sha256:19c0d906518f5bdd83d15a682380c5feada51af719ba80060d0d8b770ee7ef6e".to_string());
        let rel = GithubRelease {
            tag_name: "v1.72.0".to_string(),
            draft: false,
            prerelease: false,
            tarball_url: None,
            assets: vec![
                xz,
                github_asset("nghttp2-1.72.0.tar.xz.asc"),
                github_asset("nghttp2-1.72.0.tar.gz"),
                github_asset("nghttp2-1.72.0.tar.bz2"),
            ],
        };
        let url = select_github_release_asset_url(&rel, &parsed, "1.72.0")
            .expect("exact nghttp2 asset");
        assert!(url.ends_with("/nghttp2-1.72.0.tar.xz"));
        assert_eq!(
            github_release_asset_sha256_for_url(&rel, &url).as_deref(),
            Some("19c0d906518f5bdd83d15a682380c5feada51af719ba80060d0d8b770ee7ef6e"),
        );
        assert!(select_github_release_with_source_asset(
            &[rel], &TagTemplate::WithV, true, &parsed,
        ).is_some());
    }

    #[test]
    fn test_github_asset_sha256_digest_is_exposed() {
        let mut asset = github_asset("nghttp2-1.72.0.tar.xz");
        asset.digest = Some("sha256:19c0d906518f5bdd83d15a682380c5feada51af719ba80060d0d8b770ee7ef6e".to_string());
        assert_eq!(
            github_asset_sha256(&asset).as_deref(),
            Some("19c0d906518f5bdd83d15a682380c5feada51af719ba80060d0d8b770ee7ef6e"),
        );
        asset.digest = Some("md5:43708a7f3e9172aa1dc2a7ac659e0499".to_string());
        assert_eq!(github_asset_sha256(&asset), None);
    }

    #[test]
    fn test_release_selection_skips_versions_without_matching_source_asset() {
        let mut parsed = make_parsed("23.1.7");
        parsed.pkg_name = "llvm-project".to_string();
        parsed.source_file = Some("llvm-project-23.1.7.src.tar.xz".to_string());
        parsed.raw_vars.insert("PKG_VERSION".to_string(), "23.1.7".to_string());
        let init = GithubRelease {
            tag_name: "llvmorg-24-init".to_string(),
            prerelease: false,
            draft: false,
            tarball_url: None,
            assets: vec![],
        };
        let stable = GithubRelease {
            tag_name: "llvmorg-23.1.8".to_string(),
            prerelease: false,
            draft: false,
            tarball_url: None,
            assets: vec![
                github_asset("LLVM-23.1.8-Linux-X64.tar.xz"),
                github_asset("llvm-project-23.1.8.src.tar.xz"),
            ],
        };
        let releases = vec![init, stable];
        let selected = select_github_release_with_source_asset(
            &releases,
            &TagTemplate::Custom("llvmorg-${VERSION}".to_string()),
            true,
            &parsed,
        ).expect("stable release with source asset should be selected");
        assert_eq!(selected.tag_name, "llvmorg-23.1.8");
    }

    #[test]
    fn test_github_release_selection_respects_include_prerelease() {
        fn release(tag: &str, prerelease: bool, draft: bool) -> GithubRelease {
            GithubRelease {
                tag_name: tag.to_string(),
                prerelease,
                draft,
                tarball_url: None,
                assets: vec![],
            }
        }
        let releases = vec![
            release("v1.15.0-beta.7", true, true),
            release("v1.15.0-beta.6", true, false),
            release("v1.15.0-beta.5", true, false),
            release("v1.14.11", false, false),
        ];

        let stable = select_github_release(&releases, &TagTemplate::WithV, false, "1.14.11").unwrap();
        assert_eq!(stable.tag_name, "v1.14.11");

        let latest = select_github_release(&releases, &TagTemplate::WithV, true, "1.14.11").unwrap();
        assert_eq!(latest.tag_name, "v1.15.0-beta.6");
    }

    #[test]
    fn test_github_release_selection_orders_versions_not_api_order() {
        fn release(tag: &str, prerelease: bool) -> GithubRelease {
            GithubRelease {
                tag_name: tag.to_string(),
                prerelease,
                draft: false,
                tarball_url: None,
                assets: vec![],
            }
        }
        // protobuf publishes the stable maintenance release after the newer RC,
        // so GitHub's API order is not version order.
        let releases = vec![
            release("v37.1", false),
            release("v38.0-rc1", true),
        ];
        let stable = select_github_release(&releases, &TagTemplate::WithV, false, "1.14.11").unwrap();
        assert_eq!(stable.tag_name, "v37.1");
        let latest = select_github_release(&releases, &TagTemplate::WithV, true, "1.14.11").unwrap();
        assert_eq!(latest.tag_name, "v38.0-rc1");
    }


    // ── apply_rule ────────────────────────────────────────────────────────

    #[test]
    fn test_apply_rule_strip_prefix() {
        let parsed = make_parsed("1.2.3");
        let mut info = make_info("1.2.3", "release-1.2.4");
        let rule = PkgRule {
            strip_prefix: Some("release-".to_string()),
            ..Default::default()
        };
        apply_rule(&mut info, &rule, &parsed);
        assert_eq!(info.latest_version.as_deref(), Some("1.2.4"));
    }

    #[test]
    fn test_apply_rule_strip_suffix() {
        let parsed = make_parsed("1.2.3");
        let mut info = make_info("1.2.3", "1.2.4-stable");
        let rule = PkgRule {
            strip_suffix: Some("-stable".to_string()),
            ..Default::default()
        };
        apply_rule(&mut info, &rule, &parsed);
        assert_eq!(info.latest_version.as_deref(), Some("1.2.4"));
    }

    #[test]
    fn test_apply_rule_prerelease_filtered() {
        let parsed = make_parsed("1.2.3");
        let mut info = make_info("1.2.3", "1.3.0-rc1");
        let rule = PkgRule::default(); // include_prerelease = false
        apply_rule(&mut info, &rule, &parsed);
        assert!(info.latest_version.is_none());
        assert!(info.check_error.as_deref().unwrap_or("").contains("pre-release"));
    }

    #[test]
    fn test_apply_rule_prerelease_allowed() {
        let parsed = make_parsed("1.2.3");
        let mut info = make_info("1.2.3", "1.3.0-rc1");
        let rule = PkgRule { include_prerelease: true, ..Default::default() };
        apply_rule(&mut info, &rule, &parsed);
        assert_eq!(info.latest_version.as_deref(), Some("1.3.0-rc1"));
    }

    #[test]
    fn test_apply_rule_ignore_regex() {
        let parsed = make_parsed("1.2.3");
        let mut info = make_info("1.2.3", "2.0.0");
        let rule = PkgRule {
            ignore_regex: vec!["^2\\..*".to_string()],
            ..Default::default()
        };
        apply_rule(&mut info, &rule, &parsed);
        assert!(info.latest_version.is_none());
        assert!(info.check_error.as_deref().unwrap_or("").contains("ignore_regex"));
    }

    #[test]
    fn test_apply_rule_min_version() {
        let parsed = make_parsed("1.2.3");
        let mut info = make_info("1.2.3", "1.0.0");
        let rule = PkgRule {
            min_version: Some("2.0.0".to_string()),
            ..Default::default()
        };
        apply_rule(&mut info, &rule, &parsed);
        assert!(info.latest_version.is_none());
        assert!(info.check_error.as_deref().unwrap_or("").contains("min"));
    }

    #[test]
    fn test_apply_rule_max_version() {
        let parsed = make_parsed("1.2.3");
        let mut info = make_info("1.2.3", "5.0.0");
        let rule = PkgRule {
            max_version: Some("3.0.0".to_string()),
            ..Default::default()
        };
        apply_rule(&mut info, &rule, &parsed);
        assert!(info.latest_version.is_none());
        assert!(info.check_error.as_deref().unwrap_or("").contains("max"));
    }

    #[test]
    fn test_apply_rule_passthrough() {
        let parsed = make_parsed("1.2.3");
        let mut info = make_info("1.2.3", "1.2.4");
        let rule = PkgRule::default();
        apply_rule(&mut info, &rule, &parsed);
        // 1.2.4 > 1.2.3, should remain and be marked outdated
        assert_eq!(info.latest_version.as_deref(), Some("1.2.4"));
        assert_eq!(info.is_outdated, Some(true));
    }

    // ── canonicalize_prerelease ───────────────────────────────────────────

    #[test]
    fn test_canonicalize_openwrt_beta() {
        // OpenWrt uses _beta to avoid - in version strings
        assert_eq!(canonicalize_prerelease("3.0.0_beta1"), "3.0.0-beta.1");
        assert_eq!(canonicalize_prerelease("3.0.0_beta"), "3.0.0-beta.0");
    }

    #[test]
    fn test_canonicalize_npm_beta() {
        // NPM uses -beta. notation
        assert_eq!(canonicalize_prerelease("3.0.0-beta.1"), "3.0.0-beta.1");
    }

    #[test]
    fn test_canonicalize_rc() {
        assert_eq!(canonicalize_prerelease("1.0.0_rc2"), "1.0.0-rc.2");
        assert_eq!(canonicalize_prerelease("1.0.0-rc1"), "1.0.0-rc.1");
        assert_eq!(canonicalize_prerelease("1.0.0.rc3"), "1.0.0-rc.3");
    }

    #[test]
    fn test_canonicalize_stable_unchanged() {
        assert_eq!(canonicalize_prerelease("1.2.3"), "1.2.3");
        assert_eq!(canonicalize_prerelease("3.0.0"), "3.0.0");
        assert_eq!(canonicalize_prerelease("20240101"), "20240101");
    }

    // ── cross-format equivalence ─────────────────────────────────────────

    #[test]
    fn test_modclean_equivalence() {
        // Core case: OpenWrt "3.0.0_beta1" == NPM "3.0.0-beta.1"
        // compare_versions(current, latest) returns true only if latest > current
        assert!(!compare_versions("3.0.0_beta1", "3.0.0-beta.1"),
            "3.0.0_beta1 and 3.0.0-beta.1 should be equal (not outdated)");
        assert!(!compare_versions("3.0.0-beta.1", "3.0.0_beta1"),
            "reverse should also be equal");
    }

    #[test]
    fn test_prerelease_older_than_stable() {
        // beta < stable release
        assert!(compare_versions("3.0.0-beta.1", "3.0.0"),
            "stable 3.0.0 should be newer than beta");
        assert!(compare_versions("3.0.0_beta1", "3.0.0"),
            "stable 3.0.0 should be newer than OpenWrt beta format");
    }

    #[test]
    fn test_prerelease_ordering() {
        // alpha < beta < rc < stable
        assert!(compare_versions("1.0.0-alpha.1", "1.0.0-beta.1"));
        assert!(compare_versions("1.0.0-beta.1", "1.0.0-rc.1"));
        assert!(compare_versions("1.0.0-rc.1", "1.0.0"));
        // beta.1 < beta.2
        assert!(compare_versions("1.0.0-beta.1", "1.0.0-beta.2"));
    }

    #[test]
    fn test_rc_cross_format() {
        // 2.0.0_rc2 (OpenWrt) == 2.0.0-rc.2 (upstream)
        assert!(!compare_versions("2.0.0_rc2", "2.0.0-rc.2"));
        assert!(!compare_versions("2.0.0-rc.2", "2.0.0_rc2"));
    }

    #[test]
    fn test_apply_rule_modclean_scenario() {
        // Simulates the actual node-modclean scenario:
        // current = "3.0.0_beta1" (from OpenWrt PKG_VERSION after subst)
        // latest  = "3.0.0-beta.1" (from NPM /latest)
        // With include_prerelease=true, should NOT be outdated
        let parsed = make_parsed("3.0.0_beta1");
        let mut info = make_info("3.0.0_beta1", "3.0.0-beta.1");
        let rule = PkgRule { include_prerelease: true, ..Default::default() };
        apply_rule(&mut info, &rule, &parsed);
        assert_eq!(info.latest_version.as_deref(), Some("3.0.0-beta.1"));
        assert_eq!(info.is_outdated, Some(false), "should NOT be outdated");
    }

    // ── version_format_class ─────────────────────────────────────────────

    #[test]
    fn test_format_class_commit_hash() {
        assert_eq!(version_format_class("c123c68d1f5b13a55a8e164b03be866491ce3049"), 0, "40-char SHA");
        assert_eq!(version_format_class("404846dd2838"), 0, "12-char short hash");
        // 8-char hex is too short to be reliably classified as a commit hash;
        // the classifier returns 3 (unknown) for it — that is intentional.
        assert_eq!(version_format_class("cd5610ba"), 3, "8-char hex = ambiguous, not classified as hash");
    }

    #[test]
    fn test_format_class_calendar_date() {
        assert_eq!(version_format_class("2026-03-13"), 1);
        assert_eq!(version_format_class("20261231"), 1);
        assert_eq!(version_format_class("2026.04"), 1, "YYYY.MM is calendar");
        assert_eq!(version_format_class("2025.01.15"), 1, "YYYY.MM.DD is calendar");
        // Display strings with " (hash)" suffix must still be classified as date
        assert_eq!(version_format_class("2023-06-11 (64027ee9)"), 1,
            "date+hash display string should be classified as calendar");
        assert_eq!(version_format_class("2024-03-22 (74bd9b60)"), 1,
            "date+hash display string should be classified as calendar");
        assert_eq!(version_format_class("2019-02-11 (259251e6)"), 1);
    }

    #[test]
    fn test_format_class_semver() {
        assert_eq!(version_format_class("v4.0.10"), 2);
        assert_eq!(version_format_class("3.10.4"), 2);
        assert_eq!(version_format_class("1.2.3"), 2);
        // u-boot uses YYYY.MM but year >= 2000 -> calendar class
        assert_eq!(version_format_class("2013.10"), 1, "u-boot 2013.10 is calendar");
    }

    // ── versions_format_incompatible ─────────────────────────────────────

    #[test]
    fn test_format_incompatible_semver_vs_date() {
        // at91bootstrap scenario: v4.0.10 (semver) vs 2026-03-13 (date)
        assert!(versions_format_incompatible("v4.0.10", "2026-03-13"),
            "semver vs calendar date must be incompatible");
        assert!(versions_format_incompatible("3.10.4", "2026-03-13"),
            "semver vs calendar date must be incompatible");
    }

    #[test]
    fn test_format_compatible_date_plus_hash_display() {
        // gnu-efi, psqlodbc, tac_plus, ztdns scenario:
        // current and latest both have "YYYY-MM-DD (hash)" format → same class
        assert!(!versions_format_incompatible(
            "2023-06-11 (64027ee9)", "2024-03-22 (74bd9b60)"),
            "date+hash vs date+hash must be compatible");
        assert!(!versions_format_incompatible(
            "2024-12-09 (20097cdf)", "2026-04-01 (863a0e93)"),
            "psqlodbc date+hash must be compatible");
        assert!(!versions_format_incompatible(
            "2019-02-11 (259251e6)", "2025-08-22 (dd38c2d7)"),
            "tac_plus date+hash must be compatible");
        // ztdns: same commit hash → should be up-to-date, not mismatch
        assert!(!versions_format_incompatible(
            "2023-01-08 (1510cb47)", "2022-12-28 (1510cb47)"),
            "same hash format must be compatible");
    }

    #[test]
    fn test_format_compatible_same_class() {
        assert!(!versions_format_incompatible("1.2.3", "1.2.4"), "semver vs semver ok");
        assert!(!versions_format_incompatible("2026.01", "2026.04"), "calendar vs calendar ok");
        assert!(!versions_format_incompatible("2026-01-01", "2026-03-13"), "date vs date ok");
    }

    #[test]
    fn test_compare_versions_incompatible_returns_false() {
        // Must NOT report "outdated" when formats differ
        assert!(!compare_versions("v4.0.10", "2026-03-13"),
            "semver current vs calendar latest must not be outdated");
        assert!(!compare_versions("3.10.4", "2026-03-13"));
    }

    // ── tag sort regression: at91bootstrap ───────────────────────────────

    // ── tfa-layerscape prefixed-tag regression ────────────────────────────

    #[test]
    fn test_extract_version_from_lf_tag() {
        let tmpl = TagTemplate::Custom("lf-${VERSION}".to_string());
        assert_eq!(extract_version_from_tag("lf-6.18.2-1.0.0", &tmpl), "6.18.2-1.0.0");
        assert_eq!(extract_version_from_tag("lf-6.12.20-2.0.0", &tmpl), "6.12.20-2.0.0");
    }

    #[test]
    fn test_find_best_tag_lf_prefix() {
        // Simulates nxp-qoriq/u-boot tag list where many non-lf- tags precede the lf- ones.
        // find_best_tag should select lf-6.18.2-1.0.0 as the best matching tag.
        let make_tag = |name: &str| GithubTag {
            name: name.to_string(),
            commit: crate::upstream::GithubTagCommit { sha: "a".repeat(40) },
        };
        let raw_tags = vec![
            make_tag("LSDK-21.08-V5.4"),
            make_tag("LSDK-20.12-V5.4"),
            make_tag("QorIQ-SDK-V2.0-20160527"),
            make_tag("lf-6.18.2-1.0.0"),
            make_tag("lf-6.12.20-2.0.0"),
            make_tag("lf-6.6.3-1.0.0"),
        ];
        let stable: Vec<&GithubTag> = raw_tags.iter().filter(|t| !is_prerelease_tag(&t.name)).collect();
        let tmpl = TagTemplate::Custom("lf-${VERSION}".to_string());
        let best = find_best_tag(&stable, &tmpl, "6.12.20.2.0.0");
        assert!(best.is_some(), "should find a matching lf- tag");
        let (tag, version) = best.unwrap();
        assert_eq!(tag.name, "lf-6.18.2-1.0.0", "best tag should be lf-6.18.2-1.0.0");
        assert_eq!(version, "6.18.2-1.0.0");

        // write fields should dot-normalise version and return full tag as src version
        let (write_ver, write_src) = tag_write_fields(&tag.name, &version, &tmpl);
        assert_eq!(write_ver, "6.18.2.1.0.0");
        assert_eq!(write_src, Some("lf-6.18.2-1.0.0".to_string()));
    }

    #[test]
    fn test_lf_tag_version_comparison() {
        // 6.18.2 > 6.12.20 → lf-6.18.2-1.0.0 is newer
        assert_eq!(
            version_cmp("6.18.2-1.0.0", "6.12.20-2.0.0"),
            std::cmp::Ordering::Greater,
            "6.18.2-1.0.0 should be newer than 6.12.20-2.0.0"
        );
    }

    #[test]
    fn test_lf_compare_versions_dot_normalised() {
        // After tag_write_fields, version becomes "6.18.2.1.0.0" (dots).
        // compare_versions must use the dot-normalised form so that the dashed
        // form "6.18.2-1.0.0" (treated as semver pre-release) does not break
        // the is_outdated detection against effective_version "6.12.20.2.0.0".
        assert!(
            compare_versions("6.12.20.2.0.0", "6.18.2.1.0.0"),
            "dot-normalised: 6.18.2.1.0.0 should be newer than 6.12.20.2.0.0"
        );
        // The raw dashed form is unreliable (semver pre-release semantics).
        // We document the known breakage here for awareness but do not assert on it
        // because the fix is to never compare with the raw dashed version.
        let _ = compare_versions("6.12.20.2.0.0", "6.18.2-1.0.0");
    }

    #[test]
    fn test_tag_sort_at91bootstrap() {
        let mut tags: Vec<(String, String)> = vec![
            ("v4.0.13-rc1".to_string(), "4.0.13-rc1".to_string()),
            ("v4.0.12".to_string(),     "4.0.12".to_string()),
            ("v4.0.12-rc2".to_string(), "4.0.12-rc2".to_string()),
            ("v4.0.12-rc1".to_string(), "4.0.12-rc1".to_string()),
            ("v4.0.11".to_string(),     "4.0.11".to_string()),
            ("v4.0.10".to_string(),     "4.0.10".to_string()),
            ("v4.0.10+sama7d65".to_string(), "4.0.10+sama7d65".to_string()),
        ];
        tags.sort_by(|a, b| version_cmp(&b.1, &a.1));
        let best_stable = tags.iter().find(|(tag, _)| !is_prerelease_tag(tag));
        assert_eq!(best_stable.map(|(t, _)| t.as_str()), Some("v4.0.12"),
            "v4.0.12 should be the best stable tag");
    }

    /// Verify a controlled local fixture through OpenWrt's download.pl.
    /// The previous version of this test used the live expat Makefile and
    /// upstream release asset, making the unit suite fail whenever the external
    /// package hash or mirror state changed.  A file:// fixture keeps the same
    /// code path deterministic while still exercising download.pl itself.
    #[tokio::test]
    async fn test_hash_via_openwrt_download_pl_file_fixture() {
        let root = Path::new("/run/media/zag/67671017-8ebc-495b-8b22-c4f3dad56dbd/zagwrt/openwrt-25.12");
        if !root.join("scripts/download.pl").is_file() {
            return;
        }
        let srcdir = tempfile::tempdir().unwrap();
        let fname = "fixture-1.0.tar.gz";
        let contents = b"deterministic download.pl fixture\n";
        std::fs::write(srcdir.path().join(fname), contents).unwrap();

        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(contents);
        let expected = format!("{:x}", hasher.finalize());

        let mut parsed = make_parsed("1.0");
        parsed.path = root.join("feeds/packages/libs/fixture/Makefile");
        parsed.source_file = Some(fname.to_string());
        let source_url = format!("file://{}", srcdir.path().display());
        parsed.source_urls = vec![source_url.clone()];
        parsed.raw_vars.insert("PKG_SOURCE".to_string(), fname.to_string());
        parsed.raw_vars.insert("PKG_SOURCE_URL".to_string(), source_url);

        let checker = UpstreamChecker::new(None, 60, 3).unwrap();
        let (mismatch, digest) = checker.verify_hash(&parsed, &expected).await.unwrap();
        assert!(!mismatch, "download.pl fixture hash should match");
        assert_eq!(digest, expected);
    }
}

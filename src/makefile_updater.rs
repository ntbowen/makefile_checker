use anyhow::{Context, Result};
use std::path::Path;

/// Fields that can be updated in a Makefile.
#[derive(Debug, Default)]
pub struct MakefileUpdate {
    /// New PKG_VERSION value (plain semver/date, no hash suffix)
    pub pkg_version: Option<String>,
    /// New PKG_SOURCE_VERSION (full commit SHA)
    pub pkg_source_version: Option<String>,
    /// New PKG_SRC_VERSION (derived upstream-facing version, e.g. sqlite
    /// numeric encoding or hyphenated date)
    pub pkg_src_version: Option<String>,
    /// New PKG_SOURCE_DATE (YYYY-MM-DD)
    pub pkg_source_date: Option<String>,
    /// New PKG_HASH value
    pub pkg_hash: Option<String>,
    /// New PKG_GIT_SHORT_COMMIT value (short commit hash for git-based packages)
    pub pkg_git_short_commit: Option<String>,
    /// New PKG_MD5SUM value (MD5 hash for packages using MD5 instead of SHA256)
    pub pkg_md5sum: Option<String>,
    /// New PKG_MIRROR_HASH value (reproducible tarball hash for git-sourced packages)
    pub pkg_mirror_hash: Option<String>,
    /// New PKG_REAL_VERSION value — written when the Makefile already uses
    /// the REAL_VERSION/apk-safe split pattern.
    pub pkg_real_version: Option<String>,
    /// Structural transformation introducing the split pattern into a plain
    /// Makefile: (real_version, subst_chain).  Applied before all line-based
    /// replacements; the rewritten PKG_VERSION line is a derived expression
    /// and therefore protected from any further literal overwrite.
    pub introduce_real_version: Option<(String, String)>,
    /// golang-only: new GO_VERSION_PATCH / GO_VERSION_RC values (the
    /// decomposed variables PKG_VERSION is computed from).  Empty string
    /// empties the variable, e.g. rc→final clears GO_VERSION_RC.
    pub go_version_patch: Option<String>,
    pub go_version_rc: Option<String>,
}

/// Back up `path` to `path.bak`, then apply the given updates.
/// Only variables that are present in `update` (Some) are modified.
/// Returns the list of variable names that were actually changed.
pub fn update_makefile(path: &Path, update: &MakefileUpdate) -> Result<Vec<String>> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("read Makefile {}", path.display()))?;

    // Backup
    let bak = path.with_extension("bak");
    std::fs::write(&bak, &content)
        .with_context(|| format!("write backup {}", bak.display()))?;

    let mut changed: Vec<String> = Vec::new();
    let new_content = apply_updates(&content, update, &mut changed);

    std::fs::write(path, &new_content)
        .with_context(|| format!("write updated Makefile {}", path.display()))?;

    Ok(changed)
}

/// Apply updates to the Makefile text, returning the new content.
/// Records which variable names were changed into `changed`.
fn apply_updates(content: &str, update: &MakefileUpdate, changed: &mut Vec<String>) -> String {
    // Structural transformation first: it rewrites the PKG_VERSION line into
    // a derived expression, inserts PKG_REAL_VERSION and repoints references.
    let owned;
    let content = if let Some((real, chain)) = &update.introduce_real_version {
        owned = apply_real_version_intro(content, real, chain, changed);
        owned.as_str()
    } else {
        content
    };
    let mut result = String::with_capacity(content.len() + 64);

    for line in content.lines() {
        let new_line = try_replace_var(line, "PKG_VERSION", update.pkg_version.as_deref(), changed)
            .or_else(|| try_replace_var(line, "PKG_REAL_VERSION", update.pkg_real_version.as_deref(), changed))
            .or_else(|| try_replace_var(line, "PKG_SOURCE_VERSION", update.pkg_source_version.as_deref(), changed))
            .or_else(|| try_replace_var(line, "PKG_SRC_VERSION", update.pkg_src_version.as_deref(), changed))
            .or_else(|| try_replace_var(line, "PKG_SOURCE_DATE", update.pkg_source_date.as_deref(), changed))
            .or_else(|| try_replace_var(line, "PKG_HASH", update.pkg_hash.as_deref(), changed))
            .or_else(|| try_replace_var(line, "PKG_GIT_SHORT_COMMIT", update.pkg_git_short_commit.as_deref(), changed))
            .or_else(|| try_replace_var(line, "PKG_MD5SUM", update.pkg_md5sum.as_deref(), changed))

            .or_else(|| try_replace_var(line, "PKG_MIRROR_HASH", update.pkg_mirror_hash.as_deref(), changed))
            .or_else(|| try_replace_var(line, "GO_VERSION_PATCH", update.go_version_patch.as_deref(), changed))
            .or_else(|| try_replace_var(line, "GO_VERSION_RC", update.go_version_rc.as_deref(), changed));

        match new_line {
            Some(l) => result.push_str(&l),
            None    => result.push_str(line),
        }
        result.push('\n');
    }

    // Preserve exact trailing newline behaviour
    if !content.ends_with('\n') && result.ends_with('\n') {
        result.pop();
    }
    result
}

/// If `line` sets `var_name` (`:=`, `=`, or `?=`), replace its value with
/// `new_value` and push `var_name` into `changed`.  Returns Some(new_line)
/// on match, None otherwise.
fn try_replace_var(
    line: &str,
    var_name: &str,
    new_value: Option<&str>,
    changed: &mut Vec<String>,
) -> Option<String> {
    let new_value = new_value?; // nothing to do if not requested
    // Match "VAR_NAME<spaces>[:?]?=<spaces>..."
    let stripped = line.trim_start();
    let rest = stripped.strip_prefix(var_name)?;
    let rest = rest.trim_start();
    let (op, after_op) = if let Some(r) = rest.strip_prefix(":=") {
        (":=", r)
    } else if let Some(r) = rest.strip_prefix("?=") {
        ("?=", r)
    } else if let Some(r) = rest.strip_prefix('=') {
        ("=", r)
    } else {
        return None;
    };

    // Compute leading indentation from original line
    let indent_len = line.len() - stripped.len();
    let indent = &line[..indent_len];

    // Preserve spacing between operator and value
    let spaces: &str = {
        let trimmed = after_op.trim_start();
        let n = after_op.len() - trimmed.len();
        &after_op[..n]
    };

    // Do not overwrite a value that is itself a Makefile variable reference
    // (e.g. PKG_SOURCE_VERSION:=v$(PKG_VERSION)).  Such lines are derived
    // from PKG_VERSION and must stay as-is; only PKG_VERSION itself is updated.
    let current_value = after_op.trim();
    if current_value.contains("$(") || current_value.contains("${") {
        return None;
    }

    // Preserve a trailing inline comment (e.g.
    // `PKG_GIT_SHORT_COMMIT:=88096ef # SHA1 used within the docker executables`).
    // In Make syntax ` #` always starts a comment, so it is never part of the
    // value itself.
    let comment_suffix = current_value
        .find(" #")
        .map(|pos| &current_value[pos..])
        .unwrap_or("");

    changed.push(var_name.to_string());
    Some(format!("{}{}{}{}{}{}", indent, var_name, op, spaces, new_value, comment_suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replace_pkg_version() {
        let src = "PKG_VERSION:=1.2.3\n";
        let upd = MakefileUpdate { pkg_version: Some("1.3.0".into()), ..Default::default() };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        assert_eq!(out, "PKG_VERSION:=1.3.0\n");
        assert_eq!(ch, ["PKG_VERSION"]);
    }

    #[test]
    fn test_replace_pkg_hash() {
        let src = "PKG_HASH:=aabbcc\n";
        let upd = MakefileUpdate { pkg_hash: Some("ddeeff".into()), ..Default::default() };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        assert_eq!(out, "PKG_HASH:=ddeeff\n");
        assert_eq!(ch, ["PKG_HASH"]);
    }

    #[test]
    fn test_replace_with_spacing() {
        let src = "PKG_VERSION  :=  2.0.0\n";
        let upd = MakefileUpdate { pkg_version: Some("3.0.0".into()), ..Default::default() };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        assert_eq!(out, "PKG_VERSION:=  3.0.0\n");
        assert!(ch.contains(&"PKG_VERSION".to_string()));
    }

    #[test]
    fn test_replace_pkg_mirror_hash() {
        let src = "PKG_MIRROR_HASH:=oldhash\n";
        let upd = MakefileUpdate { pkg_mirror_hash: Some("newhash".into()), ..Default::default() };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        assert_eq!(out, "PKG_MIRROR_HASH:=newhash\n");
        assert_eq!(ch, ["PKG_MIRROR_HASH"]);
    }

    #[test]
    fn test_derived_source_version_not_overwritten() {
        // lua-libmodbus: PKG_SOURCE_VERSION:=v$(PKG_VERSION) is derived,
        // must not be replaced with a literal even when write_pkg_source_version is set.
        let src = "PKG_VERSION:=0.7\nPKG_SOURCE_VERSION:=v$(PKG_VERSION)\n";
        let upd = MakefileUpdate {
            pkg_version: Some("0.8".into()),
            pkg_source_version: Some("v0.8".into()),
            ..Default::default()
        };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        assert!(out.contains("PKG_VERSION:=0.8"), "PKG_VERSION should update");
        assert!(out.contains("PKG_SOURCE_VERSION:=v$(PKG_VERSION)"),
            "derived PKG_SOURCE_VERSION must not be replaced with literal");
        assert!(!ch.contains(&"PKG_SOURCE_VERSION".to_string()),
            "PKG_SOURCE_VERSION must not appear in changed list");
    }

    #[test]
    fn test_no_change_when_not_requested() {
        let src = "PKG_VERSION:=1.0\nPKG_HASH:=abc\n";
        // PKG_SRC_VERSION is rewritten in sync with PKG_VERSION (sqlite shape)
        let content = "PKG_VERSION:=3.55.0\nPKG_SRC_VERSION:=3530400\n";
        let mut changed = Vec::new();
        let upd = MakefileUpdate {
            pkg_version: Some("3.56.0".into()),
            pkg_src_version: Some("3560000".into()),
            ..Default::default()
        };
        let out = apply_updates(content, &upd, &mut changed);
        assert!(out.contains("PKG_VERSION:=3.56.0"));
        assert!(out.contains("PKG_SRC_VERSION:=3560000"));
        assert!(!out.contains("3530400"));
        assert!(changed.contains(&"PKG_SRC_VERSION".to_string()));

        // PKG_GIT_SHORT_COMMIT keeps its trailing inline comment
        let content = "PKG_GIT_SHORT_COMMIT:=88096ef # SHA1 used within the docker executables\n";
        let mut changed = Vec::new();
        let upd = MakefileUpdate {
            pkg_git_short_commit: Some("57d3ebd".into()),
            ..Default::default()
        };
        let out = apply_updates(content, &upd, &mut changed);
        assert_eq!(
            out,
            "PKG_GIT_SHORT_COMMIT:=57d3ebd # SHA1 used within the docker executables\n"
        );

        let upd = MakefileUpdate { pkg_version: Some("2.0".into()), ..Default::default() };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        assert!(out.contains("PKG_VERSION:=2.0"));
        assert!(out.contains("PKG_HASH:=abc")); // unchanged
        assert_eq!(ch, ["PKG_VERSION"]);
    }
    #[test]
    fn test_introduce_real_version_singbox_shape() {
        // Acceptance fixture mirroring net/sing-box: the checker previously
        // wrote the raw upstream version `1.15.0-beta.6` into PKG_VERSION,
        // which apk rejects ("package version is invalid").  The structural
        // transformation must reproduce the maintainer-verified split.
        let src = concat!(
            "PKG_NAME:=sing-box\n",
            "PKG_VERSION:=1.15.0-beta.6\n",
            "PKG_RELEASE:=1\n",
            "\n",
            "PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz\n",
            "PKG_SOURCE_URL:=https://codeload.github.com/SagerNet/sing-box/tar.gz/v$(PKG_VERSION)?\n",
            "PKG_HASH:=635a07095c2e105bc49298cca99e99e241c17b9785a0eb0ceac3b18429ca3227\n",
            "\n",
            "GO_PKG_LDFLAGS_X:=$(GO_PKG)/constant.Version=$(PKG_VERSION)\n",
        );
        let upd = MakefileUpdate {
            introduce_real_version: Some((
                "1.15.0-beta.6".into(),
                "$(subst -beta.,_beta,$(PKG_REAL_VERSION))".into(),
            )),
            ..Default::default()
        };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);

        assert!(out.contains("PKG_REAL_VERSION:=1.15.0-beta.6\n"));
        assert!(out.contains("PKG_VERSION:=$(subst -beta.,_beta,$(PKG_REAL_VERSION))\n"));
        // build dir inserted with variant-aware form
        assert!(out.contains(
            "PKG_BUILD_DIR:=$(BUILD_DIR)/$(if $(BUILD_VARIANT),$(PKG_NAME)-$(BUILD_VARIANT)/)$(PKG_NAME)-$(PKG_REAL_VERSION)\n"
        ));
        // upstream-facing references repointed
        assert!(out.contains("PKG_SOURCE:=$(PKG_NAME)-$(PKG_REAL_VERSION).tar.gz\n"));
        assert!(out.contains("tar.gz/v$(PKG_REAL_VERSION)?\n"));
        assert!(out.contains("GO_PKG_LDFLAGS_X:=$(GO_PKG)/constant.Version=$(PKG_REAL_VERSION)\n"));
        // the raw version must never again appear as a literal PKG_VERSION
        assert!(!out.contains("PKG_VERSION:=1.15.0-beta.6"));
        assert!(ch.contains(&"PKG_REAL_VERSION".to_string()));
        assert!(ch.contains(&"PKG_BUILD_DIR".to_string()));
    }

    #[test]
    fn test_introduce_real_version_preserves_existing_build_dir() {
        let src = concat!(
            "PKG_VERSION:=38.0-rc1\n",
            "PKG_BUILD_DIR:=$(BUILD_DIR)/custom-$(PKG_VERSION)\n",
        );
        let upd = MakefileUpdate {
            introduce_real_version: Some((
                "38.0-rc1".into(),
                "$(subst -rc,_rc,$(PKG_REAL_VERSION))".into(),
            )),
            ..Default::default()
        };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        // existing build dir is repointed, no duplicate inserted
        assert_eq!(out.matches("PKG_BUILD_DIR").count(), 1);
        assert!(out.contains("PKG_BUILD_DIR:=$(BUILD_DIR)/custom-$(PKG_REAL_VERSION)\n"));
    }

    #[test]
    fn test_write_real_version_when_pattern_exists() {
        // Pattern already present: a plain variable write to PKG_REAL_VERSION
        // must work and PKG_VERSION's derived expression must stay untouched.
        let src = concat!(
            "PKG_REAL_VERSION:=1.14.0\n",
            "PKG_VERSION:=$(subst -beta.,_beta,$(PKG_REAL_VERSION))\n",
        );
        let upd = MakefileUpdate {
            pkg_real_version: Some("1.15.0-beta.6".into()),
            ..Default::default()
        };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        assert!(out.contains("PKG_REAL_VERSION:=1.15.0-beta.6\n"));
        assert!(out.contains("PKG_VERSION:=$(subst -beta.,_beta,$(PKG_REAL_VERSION))\n"));
        assert_eq!(ch, ["PKG_REAL_VERSION"]);
    }

    #[test]
    fn test_intro_version_then_no_literal_overwrite() {
        // The rewritten PKG_VERSION line is a derived expression; a stray
        // pkg_version write in the same update must not clobber it.
        let src = "PKG_VERSION:=1.15.0-beta.6\n";
        let upd = MakefileUpdate {
            pkg_version: Some("should-never-land".into()),
            introduce_real_version: Some((
                "1.15.0-beta.6".into(),
                "$(subst -beta.,_beta,$(PKG_REAL_VERSION))".into(),
            )),
            ..Default::default()
        };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        assert!(!out.contains("should-never-land"));
        assert!(out.contains("PKG_VERSION:=$(subst -beta.,_beta,$(PKG_REAL_VERSION))\n"));
    }




    #[test]
    fn test_version_bump_never_touches_rockspec_revision() {
        // lyaml shape: the rockspec filename inside Build/Compile carries an
        // upstream-controlled rockspec revision (-2) which is NOT a variable
        // assignment and must survive any version update verbatim.
        let src = concat!(
            "PKG_NAME:=lyaml\n",
            "PKG_VERSION:=6.2.10\n",
            "PKG_RELEASE:=2\n",
            "PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz\n",
            "PKG_HASH:=ff2ae6c2c25941e44cd5bfd0fdc837f70c077571539e27fdf61443c5e6654de7\n",
            "\n",
            "define Build/Compile\n",
            "\tcd $(PKG_BUILD_DIR) && \\\n",
            "\tluarocks make --pack-binary-rock lyaml-$(PKG_VERSION)-2.rockspec \\\n",
            "\t\tLUA_LIBDIR=$(STAGING_DIR)/usr/lib/lua\n",
            "endef\n",
        );
        let upd = MakefileUpdate {
            pkg_version: Some("6.2.11".into()),
            pkg_hash: Some("00".into()),
            ..Default::default()
        };
        let mut ch = vec![];
        let out = apply_updates(src, &upd, &mut ch);
        // version line updated
        assert!(out.contains("PKG_VERSION:=6.2.11\n"));
        // rockspec line: completely untouched — the -2 revision survives and
        // the $(PKG_VERSION) reference is intact
        assert!(out.contains("luarocks make --pack-binary-rock lyaml-$(PKG_VERSION)-2.rockspec \\\n"));
        // only real variable assignments were rewritten
        assert!(ch.contains(&"PKG_VERSION".to_string()));
        assert!(ch.contains(&"PKG_HASH".to_string()));
        assert_eq!(ch.len(), 2);
    }


    #[test]
    fn test_update_go_version_decomposed() {
        let content = "GO_VERSION_MAJOR_MINOR:=1.27\nGO_VERSION_PATCH:=1\nGO_VERSION_RC:=\nPKG_HASH:=aaa\n";
        let upd = MakefileUpdate {
            go_version_patch: Some("5".into()),
            go_version_rc: Some("".into()),
            pkg_hash: Some("bbb".into()),
            ..Default::default()
        };
        let mut changed = Vec::new();
        let out = apply_updates(content, &upd, &mut changed);
        assert!(out.contains("GO_VERSION_PATCH:=5\n"), "patch rewritten: {}", out);
        assert!(out.contains("GO_VERSION_RC:=\n"), "rc stays empty: {}", out);
        assert!(out.contains("GO_VERSION_MAJOR_MINOR:=1.27\n"), "line var untouched");
        assert!(out.contains("PKG_HASH:=bbb\n"));
        assert!(changed.contains(&"GO_VERSION_PATCH".to_string()));
    }

    #[test]
    fn test_update_go_version_rc_bump() {
        let content = "GO_VERSION_PATCH:=\nGO_VERSION_RC:=1\n";
        let upd = MakefileUpdate {
            go_version_patch: Some("".into()),
            go_version_rc: Some("2".into()),
            ..Default::default()
        };
        let mut changed = Vec::new();
        let out = apply_updates(content, &upd, &mut changed);
        assert!(out.contains("GO_VERSION_RC:=2\n"), "rc rewritten: {}", out);
        assert!(changed.contains(&"GO_VERSION_RC".to_string()));
    }
}

/// Introduce the PKG_REAL_VERSION/apk-safe split into a plain Makefile.
///
/// Transformation (mirrors verified maintainer practice in sing-box and
/// protobuf-compat):
///
/// 1. The literal `PKG_VERSION` line is replaced by two lines:
///    `PKG_REAL_VERSION:=<real>` followed by `PKG_VERSION:=<subst chain>`.
/// 2. Every other `$(PKG_VERSION)`/`${PKG_VERSION}` reference is repointed
///    to PKG_REAL_VERSION — those references are upstream-facing (source
///    filename, download URL, ldflags version strings), while PKG_VERSION's
///    apk-safe value is only consumed by the packaging metadata itself.
/// 3. When the Makefile has no explicit PKG_BUILD_DIR, one is inserted after
///    the new PKG_VERSION line: the tarball still extracts to a directory
///    named after the REAL version, but the default build dir is derived
///    from the now-mangled PKG_VERSION.  The inserted line uses the
///    variant-aware form so multi-variant packages keep per-variant build
///    directories.
fn apply_real_version_intro(
    content: &str,
    real: &str,
    chain: &str,
    changed: &mut Vec<String>,
) -> String {
    let mut out = String::with_capacity(content.len() + 128);
    let mut version_line_done = false;
    let has_build_dir = content.lines().any(|l| {
        let s = l.trim_start();
        s.starts_with("PKG_BUILD_DIR:=") || s.starts_with("PKG_BUILD_DIR=")
    });
    let mut build_dir_inserted = has_build_dir;
    let build_dir_line = format!(
        "PKG_BUILD_DIR:=$(BUILD_DIR)/$(if $(BUILD_VARIANT),$(PKG_NAME)-$(BUILD_VARIANT)/)$(PKG_NAME)-$(PKG_REAL_VERSION)"
    );

    for line in content.lines() {
        let stripped = line.trim_start();
        let is_version_def = !version_line_done && {
            let rest = stripped.strip_prefix("PKG_VERSION");
            match rest {
                Some(r) => {
                    let r = r.trim_start();
                    r.starts_with(":=") || r.starts_with("?=") || r.starts_with('=')
                }
                None => false,
            }
        };

        if is_version_def {
            let indent_len = line.len() - stripped.len();
            let indent = &line[..indent_len];
            out.push_str(indent);
            out.push_str("PKG_REAL_VERSION:=");
            out.push_str(real);
            out.push('\n');
            out.push_str(indent);
            out.push_str("PKG_VERSION:=");
            out.push_str(chain);
            out.push('\n');
            version_line_done = true;
            changed.push("PKG_REAL_VERSION".to_string());
            continue;
        }

        // Defer PKG_BUILD_DIR insertion to just after the hash metadata
        // block (PKG_HASH / PKG_MD5SUM / PKG_MIRROR_HASH) — the conventional
        // position in OpenWrt package Makefiles — rather than directly after
        // PKG_VERSION.  Falls back to the version site when no hash variable
        // exists at all.
        if version_line_done && !build_dir_inserted {
            let is_hash_line = stripped.starts_with("PKG_HASH:=")
                || stripped.starts_with("PKG_MD5SUM:=")
                || stripped.starts_with("PKG_MIRROR_HASH:=");
            if is_hash_line {
                // Insert before the hash line: PKG_BUILD_DIR belongs to the
                // source-extraction metadata group (matches the maintainer-
                // verified layout in net/sing-box).
                out.push_str(&build_dir_line);
                out.push('\n');
                changed.push("PKG_BUILD_DIR".to_string());
                build_dir_inserted = true;
                // fall through to emit the hash line itself below
            }
        }

        // Repoint remaining upstream-facing references.  Skip the
        // PKG_REAL_VERSION subst chain lines we just emitted (they are not
        // part of the original content loop anyway) — every other reference
        // to PKG_VERSION denotes the upstream version string.
        if line.contains("$(PKG_VERSION)") || line.contains("${PKG_VERSION}") {
            let rewritten = line
                .replace("$(PKG_VERSION)", "$(PKG_REAL_VERSION)")
                .replace("${PKG_VERSION}", "${PKG_REAL_VERSION}");
            out.push_str(&rewritten);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }

    if !build_dir_inserted && version_line_done {
        // No hash variable existed — fall back to inserting right after the
        // PKG_VERSION subst chain line.
        let chain_line = format!("PKG_VERSION:={}\n", chain);
        if let Some(pos) = out.find(&chain_line) {
            let insert_at = pos + chain_line.len();
            out.insert_str(insert_at, &format!("{}\n", build_dir_line));
            changed.push("PKG_BUILD_DIR".to_string());
        }
    }
    if !content.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out

}

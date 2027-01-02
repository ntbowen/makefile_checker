//! APK version safety transformation.
//!
//! apk treats the LAST `-` in a package version as the separator before the
//! package revision (`-r1`), so any hyphen inside the upstream version makes
//! `apk mkpkg` fail with "package version is invalid".  When upstream uses
//! hyphenated versions (`1.15.0-beta.6`, `38.0-rc1`, `6.12.20-2.0.0`) the
//! OpenWrt Makefile must therefore split the version into two variables:
//!
//! ```make
//! PKG_REAL_VERSION:=1.15.0-beta.6        # upstream-facing: tags, filenames
//! PKG_VERSION:=$(subst -beta.,_beta,$(PKG_REAL_VERSION))   # apk-safe
//! ```
//!
//! Transformation rules (matching verified maintainer practice):
//! - prerelease keywords `-alpha`/`-beta`/`-rc`/`-pre` map to apk's native
//!   prerelease suffixes `_alpha`/`_beta`/`_rc`/`_pre`, which sort BEFORE the
//!   bare release in apk version comparison — preserving upstream ordering;
//!   a trailing dot after the keyword is folded into the suffix (`-beta.6`
//!   becomes `_beta6`, not `_beta.6`).
//! - a hyphen followed by a DIGIT (non-prerelease, e.g. `6.12.20-2.0.0`)
//!   becomes a dot, so the transformed version sorts AFTER the bare base
//!   version — again preserving upstream ordering;
//! - a hyphen followed by a LETTER that is not a prerelease keyword is an
//!   upstream codename suffix (e.g. nDPI `6.1-qubitowl`).  Such suffixes
//!   CANNOT be encoded into an apk version at all: apk accepts at most one
//!   letter directly attached to digits (`6.1a`) and rejects multi-letter
//!   runs as well as dot-separated alphabetic components (`6.1.qubitowl`,
//!   `6.1qubitowl` are all invalid — verified against apk mkpkg).  The only
//!   correct transformation is stripping the suffix entirely:
//!   `$(firstword $(subst -, ,$(PKG_REAL_VERSION)))`.  Ordering is preserved
//!   because the numeric prefix itself increments across releases.

/// True when the upstream version string cannot be written into PKG_VERSION
/// verbatim because apk would misparse it.
pub fn apk_version_needs_transform(version: &str) -> bool {
    version.contains('-')
}

/// Prerelease keywords that have native apk suffix semantics.
const PRERELEASE_KEYWORDS: &[&str] = &["alpha", "beta", "pre", "rc"];

/// Generate the Make `$(subst ...)` chain that transforms PKG_REAL_VERSION
/// into an apk-safe PKG_VERSION for the given upstream version shape.
///
/// The chain is nested so that prerelease-keyword substitutions run first
/// (innermost) and the generic hyphen-to-dot fallback runs last (outermost).
/// Returns None when the version is already apk-safe.
/// True when the first hyphen of the version is immediately followed by an
/// ASCII letter that does NOT begin a prerelease keyword — the signature of
/// an upstream codename suffix (`6.1-qubitowl`).
fn is_codename_suffixed(version: &str) -> bool {
    let Some(pos) = version.find('-') else { return false };
    let after = &version[pos + 1..];
    let Some(c) = after.chars().next() else { return false };
    if !c.is_ascii_alphabetic() {
        return false;
    }
    !PRERELEASE_KEYWORDS.iter().any(|kw| after.starts_with(kw))
}

pub fn apk_version_subst_chain(version: &str) -> Option<String> {
    if !apk_version_needs_transform(version) {
        return None;
    }
    // Codename-suffixed versions: the suffix cannot be represented in apk's
    // version grammar by any substitution, so strip it wholesale.  (Mixed
    // codename+prerelease shapes are pathological and have no real sample;
    // the prerelease-keyword logic below takes precedence in those cases.)
    if is_codename_suffixed(version)
        && !PRERELEASE_KEYWORDS.iter().any(|kw| version.contains(&format!("-{}", kw)))
    {
        return Some("$(firstword $(subst -, ,$(PKG_REAL_VERSION)))".to_string());
    }
    let mut expr = "$(PKG_REAL_VERSION)".to_string();
    // Detect which prerelease keywords actually appear, in two shapes:
    // `-kw.` (dot-separated prerelease number) and bare `-kw` (attached or no
    // number).  Dotted shapes must be substituted first because the bare
    // pattern would otherwise consume the keyword and leave the dot behind.
    for kw in PRERELEASE_KEYWORDS {
        let dotted = format!("-{}.", kw);
        if version.contains(&dotted) {
            expr = format!("$(subst {},_{},{})", dotted, kw, expr);
        }
    }
    for kw in PRERELEASE_KEYWORDS {
        let bare = format!("-{}", kw);
        // Only emit the bare form when `-kw` occurs without a trailing dot;
        // when every occurrence is `-kw.` the dotted subst already covers it.
        let mut rest = version;
        let mut needs_bare = false;
        while let Some(pos) = rest.find(&bare) {
            let after = &rest[pos + bare.len()..];
            if !after.starts_with('.') {
                needs_bare = true;
                break;
            }
            rest = &rest[pos + bare.len()..];
        }
        if needs_bare {
            expr = format!("$(subst {},_{},{})", bare, kw, expr);
        }
    }
    // Generic fallback: any remaining hyphen becomes a dot.  Only added when
    // needed — either no keyword matched at all, or hyphens exist outside the
    // keyword occurrences.
    let after_keywords = {
        let mut v = version.to_string();
        for kw in PRERELEASE_KEYWORDS {
            // remove one dotted or bare occurrence for detection purposes
            let dotted = format!("-{}.", kw);
            if let Some(pos) = v.find(&dotted) {
                v.replace_range(pos..pos + dotted.len(), "");
            } else {
                let bare = format!("-{}", kw);
                if let Some(pos) = v.find(&bare) {
                    v.replace_range(pos..pos + bare.len(), "");
                }
            }
        }
        v
    };
    if after_keywords.contains('-') || expr == "$(PKG_REAL_VERSION)" {
        expr = format!("$(subst -,.,{})", expr);
    }
    Some(expr)
}

/// Evaluate the transformation for a concrete version, mirroring what the
/// generated subst chain would produce.  Used for tests and for displaying
/// the resulting PKG_VERSION to the user.
pub fn apk_safe_version(version: &str) -> String {
    if is_codename_suffixed(version)
        && !PRERELEASE_KEYWORDS.iter().any(|kw| version.contains(&format!("-{}", kw)))
    {
        return version.split('-').next().unwrap_or(version).to_string();
    }
    let mut v = version.to_string();
    for kw in PRERELEASE_KEYWORDS {
        let dotted = format!("-{}.", kw);
        if v.contains(&dotted) {
            v = v.replacen(&dotted, &format!("_{}", kw), 1);
        }
    }
    for kw in PRERELEASE_KEYWORDS {
        let bare = format!("-{}", kw);
        let dotted = format!("-{}.", kw);
        // A bare substitution must not fire where the dotted form already
        // consumed the keyword; mirror the generated chain: since the dotted
        // pass ran first, any remaining `-kw` is necessarily non-dotted.
        if v.contains(&bare) && !v.contains(&dotted) {
            v = v.replacen(&bare, &format!("_{}", kw), 1);
        }
    }
    v.replace('-', ".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_needs_transform() {
        assert!(!apk_version_needs_transform("1.15.0"));
        assert!(apk_version_needs_transform("1.15.0-beta.6"));
        assert!(apk_version_needs_transform("38.0-rc1"));
    }

    #[test]
    fn test_subst_chain_singbox() {
        let chain = apk_version_subst_chain("1.15.0-beta.6").unwrap();
        assert_eq!(chain, "$(subst -beta.,_beta,$(PKG_REAL_VERSION))");
        assert_eq!(apk_safe_version("1.15.0-beta.6"), "1.15.0_beta6");
    }

    #[test]
    fn test_subst_chain_protobuf_rc() {
        let chain = apk_version_subst_chain("38.0-rc1").unwrap();
        assert_eq!(chain, "$(subst -rc,_rc,$(PKG_REAL_VERSION))");
        assert_eq!(apk_safe_version("38.0-rc1"), "38.0_rc1");
    }

    #[test]
    fn test_subst_chain_non_prerelease_hyphen() {
        // lf-style versions: hyphen becomes dot so ordering is preserved
        let chain = apk_version_subst_chain("6.12.20-2.0.0").unwrap();
        assert_eq!(chain, "$(subst -,.,$(PKG_REAL_VERSION))");
        assert_eq!(apk_safe_version("6.12.20-2.0.0"), "6.12.20.2.0.0");
    }

    #[test]
    fn test_subst_chain_3proxy_pre() {
        // bare prerelease keyword with attached number, no dot
        let chain = apk_version_subst_chain("1.1.0-pre3").unwrap();
        assert_eq!(chain, "$(subst -pre,_pre,$(PKG_REAL_VERSION))");
        assert_eq!(apk_safe_version("1.1.0-pre3"), "1.1.0_pre3");
    }

    #[test]
    fn test_subst_chain_codename_suffix() {
        // nDPI-style alphabetic codename: no letter-carrying encoding exists
        // in apk's grammar (verified: 6.1.qubitowl, 6.1qubitowl, 6.1_qubitowl
        // are ALL rejected by apk mkpkg), so the suffix must be stripped.
        let chain = apk_version_subst_chain("6.1-qubitowl").unwrap();
        assert_eq!(chain, "$(firstword $(subst -, ,$(PKG_REAL_VERSION)))");
        assert_eq!(apk_safe_version("6.1-qubitowl"), "6.1");
    }

    #[test]
    fn test_no_transform_for_clean_versions() {
        assert_eq!(apk_version_subst_chain("1.15.0"), None);
        assert_eq!(apk_version_subst_chain("2.6.2"), None);
    }
}

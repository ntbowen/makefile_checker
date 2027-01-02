# makefile_checker agent notes

## Git workflow

- After every commit-worthy change, also push to `origin/main`
  (https://github.com/ntbowen/makefile_checker) — the user requires the remote
  to stay in sync with local work. Do not leave committed work unpushed.

## Batch mode

`makefile_checker --apply [--path DIR]... [--pkg NAME]... [--dry-run]` runs the
full check-and-write pipeline without prompting: scan → parallel upstream
check → select actionable packages (outdated-and-writeable, hash-mismatch
repairs, stale companion-variable repairs) → fetch hash/commit through the
SAME shared helpers as interactive mode (`fetch_update_hash`,
`fetch_tracked_commit` — do not duplicate their artifact-identity logic) →
`update_makefile`.  A hash-fetch failure skips the whole package rather than
writing a version bump without its hash.  `--pkg` matches pkg_name or folder
name, comma-separated or repeated.  Exit code is nonzero when any package
errors.  `--help` prints usage.

## Verification commands

- `cargo test --offline`
- `cargo build --release --offline`
- `git diff --check`

Network-backed integration tests are marked `#[ignore]`; run them selectively with
`cargo test --offline <test-name> -- --ignored --nocapture`.

## Upstream/hash detection invariants

These rules are distilled from real package failures. Preserve them when adding new
source-type special cases:

1. Artifact identity is authoritative. Never substitute a different artifact kind
   when a download or API call fails:
   - uploaded `/releases/download/` asset != GitHub codeload auto-archive;
   - OpenWrt git mirror tarball != forge-generated codeload archive;
   - `.tar.gz` != `.tar.xz` != `.tar.bz2`, even when their uncompressed contents match.
2. For GitHub uploaded release assets, prefer the API-provided asset `digest`
   (`sha256:<hex>`) over re-downloading the asset solely to calculate `PKG_HASH`.
   Use it only for the exact selected release asset; otherwise fall back to the
   normal download path.
3. A release-asset package must never fall back to tags/codeload. If no matching
   uploaded asset exists, report that explicitly. Tags fallback is valid only for
   packages whose Makefile already consumes codeload/archive URLs.
4. Network/TLS/mirror failures must not change artifact selection semantics. Retry
   the same authoritative artifact; fail explicitly if it cannot be obtained.
5. GitHub API ordering is not version ordering. Extract versions and sort/compare
   them explicitly instead of taking the first API result.
6. Preserve exact upstream tag spelling for URLs and `PKG_SOURCE_VERSION`; use
   normalized versions only for comparison and `PKG_VERSION` writing.
7. Treat tag/version transforms as first-class cases: prefixes, `v` prefix,
   dot/underscore conversion, dot removal, hyphen/dot pre-release normalization,
   and package-specific version variables.
8. Asset filename shapes can migrate upstream (for example a filename component is
   dropped). Prefer exact old-shape matches, then progressively shortened prefix
   shapes, while still excluding binary/architecture artifacts.
9. Detect incompatible versioning schemes before ordering. Fixed-width zero-padded
   build numbers such as `0132` are not necessarily comparable with normal semver.
10. Only a full 40-character hexadecimal string is a commit hash for update logic.
    Long tag names, short hashes, and derived tag expressions are not commits.
11. Mirror lag is not upstream absence. OpenWrt mirrors may lack a brand-new file;
    that is a availability problem, not evidence that the upstream asset URL is wrong.
12. Turn every real-world bad sample into a deterministic fixture test first, then
    optionally keep a live ignored integration test. Do not encode one-off package
    hacks when the sample represents a reusable rule.
13. Artifact URL reconstruction must replicate download.pl join semantics exactly:
    mirror token + "/" + filename, unconditionally.  The parser strips trailing
    '?' from PKG_SOURCE_URL for backend detection, but that '?' is load-bearing
    for codeload URLs (everything after it is a query string codeload ignores).
    Probe/download paths must use the RAW expanded tokens
    (`expanded_source_url_tokens`), never the normalised source_urls — joining
    onto a stripped codeload token yields ".../tag/<file>" (404) and caused a
    phantom-version false positive on tailscale.  The same bug existed in
    verify_hash's direct-HTTP fallback (used when no OpenWrt download.pl root
    is found): every codeload package silently failed hash verification
    (mismatch=None) until 0.1.127 — surfaced by libndpi.
15. A 404 on repo-level GitHub endpoints is a dead upstream, not missing
    metadata.  Renames redirect (the zstd case), so 404 means deleted/private/
    renamed-without-redirect.  The signal must surface as check_error and must
    NEVER be masked by the Repology/Anitya fallback — those caches still carry
    what once existed and would report the package up-to-date while the
    artifact source is gone.  First-page tags/releases fetch failures are the
    true cause of "nothing found", surface them instead of a generic no-match.
14. A bare git tag is not a release.  tailscale tags v1.107.0-pre (lightweight,
    no release object, no annotation) to open a development cycle while the
    newest actual release is the annotated v1.106.8.  The include_prerelease
    policy exists exactly for this: with it off, pre/rc tags are filtered and
    the stable line surfaces.  upstream OpenWrt tracks the stable line.
15. Prerelease filtering is relative to the tracked line (0.1.130).  When the
    current version is itself prerelease-shaped, candidates must INCLUDE
    prereleases — filtering them hides the package's own version line
    entirely (avahi tracking 0.9-rc* reported latest=0.8 and looked
    healthy).  This does not weaken invariant 14: stable-line packages still
    never jump INTO prereleases.  effective_include_prerelease() is the
    single implementation, applied in both check_inner and apply_rule.
16. write_pkg_version is populated unconditionally by the github tags/release
    paths, even when versions are equal modulo spelling — the apk-safety
    bump branch must therefore gate on is_outdated == Some(true).  Otherwise
    upstream avahi's healthy form (PKG_VERSION 0.9_rc5 — already the apk-safe
    spelling of tag v0.9-rc5, with hardcoded upstream-spelling artifact
    references) gets a spurious introduce_real_version rewrite.
17. Half-done manual bumps leave the artifact ref pointing at a different
    upstream version than PKG_VERSION claims (avahi declared 0.9-rc5 while
    the whole pipeline fetched v0.9-rc4 — artifact self-consistent, so hash
    verification passed and nothing else fired).  Detected statically by
    artifact_version_inconsistency(): extract the codeload/archive ref
    version and compare separator-normalized segment sequences against
    PKG_VERSION/effective version.  Separator choice is NOT significant
    (lm-sensors tags 3-6-2 for 3.6.2; lua-openssl 0.10.0-0 vs 0.10.0.0) —
    only segment content is.  Surfaced as a scan-time lint warning in batch
    and interactive modes; tuned to zero false positives across the full
    1156-package feeds tree.

## Known verification examples

- `nghttp2`: uploaded `nghttp2-1.72.0.tar.xz` digest is
  `19c0d906518f5bdd83d15a682380c5feada51af719ba80060d0d8b770ee7ef6e`; the codeload
  archive hash is different and must not be used.
- `curl`: tag `curl-8_24_0` carries uploaded asset `curl-8.24.0.tar.xz` with digest
  `fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174`.
- `xz`: release `v5.8.5` carries several compression formats; the exact Makefile
  artifact `xz-5.8.5.tar.bz2` has digest
  `68510a9bfaf7ab6b76d2020dcbe1500d8d242b2f5fcb1402e18d31e3b8b58273`. Do not use
  the sibling `.tar.gz` or `.tar.xz` assets.
- `zstd`: the `facebook/zstd` repository redirects to `meta/zstd`; use the
  redirected API response but still select the exact Makefile artifact. Release
  `v1.6.0` asset `zstd-1.6.0.tar.gz` has digest
  `2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8`. Sidecar
  `.sha256` and `.sig` files are not source archives.
- `expat`: tag `R_2_11_0` (underscore-substituted) ships five compression formats
  (`.tar.bz2`/`.tar.bz3`/`.tar.gz`/`.tar.lz`/`.tar.xz`) plus Windows binaries in one
  release; the exact Makefile artifact `expat-2.11.0.tar.gz` has digest
  `b3e3fcbb629e4d357a9cc0af5b146b85959bcf1cefe87e529d2c0a9234be737f`. Sibling
  formats and `.asc` sidecars must never be substituted.
- `libffi`: release `v3.8.3` mixes the source tarball with msvc binary zips
  (`libffi-3.8.3-arm64-msvc-binaries.zip` etc.); the exact Makefile artifact
  `libffi-3.8.3.tar.gz` has digest
  `ec4eced49619165c5a18a66b00a0a501250e74eb1b0e7b6547c8beabf95a98e2`.
- `libseccomp`: release `v2.6.2` uses `.SHA256SUM` / `.SHA256SUM.asc` sidecars in
  addition to `.asc`; none of them are source artifacts. The exact Makefile
  artifact `libseccomp-2.6.2.tar.gz` has digest
  `6b845d352c6d7887d8d134c43d86850d40f5dcee11ad1675c18197ae4d869d42`.
- `containerd`/`dockerd`/`docker` (codeload archives): when the Makefile itself
  declares a codeload tarball, that IS the artifact identity — do not "upgrade"
  it to a release asset even when the project also publishes releases. Verified
  hashes: containerd-2.4.4 `2b0627201f26aae996f7b38497be1b1468b15f686a1222be3fd9f6cf1e7fe4f0`,
  dockerd-29.10.2 `caf374d29b3436b06a77c6878d305df061aab2c5fbac493f28ca4a5b257f5e5b`,
  docker-29.10.2 `484b866122bdd9a6487cba611b1dc8cd0fa1f5103555ea6fcfd313f3350b486b`.
- `PKG_GIT_SHORT_COMMIT`: must be the *peeled commit* of the release tag
  (matching `git fetch <tag>` + `git rev-parse --short=7 HEAD` semantics used by
  `utils/dockerd/git-short-commit.sh`), never the annotated tag object sha.
  Example: docker/cli `v29.10.2` tag object is `42ad5c95...` but the correct
  short commit is `57d3ebd` (peeled commit `57d3ebd5...`); moby `docker-v29.10.2`
  peels to `d47b472`. The GitHub tags API already reports the peeled commit.
  Stale values are repaired even without a version bump, and trailing inline
  comments on the variable line must be preserved when rewriting.
- `libsodium`: dual-mirror Makefile (plain directory `download.libsodium.org`
  plus GitHub release asset mirror with `1.0.23-RELEASE` tag suffix). Both
  mirrors carry the same artifact; `libsodium-1.0.23.tar.gz` has SHA-256
  `7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4`. The
  release also ships a *different artifact* `libsodium-1.0.23-mingw.tar.gz`
  that shares both prefix and extension — exact filename matching must reject
  it — plus `.minisig`/`.minisig2` sidecar types.
- `sqlite`: upstream versions have two forms — dotted `3.55.0` (PKG_VERSION,
  used by metadata sources like Anitya) and the numeric amalgamation encoding
  `3550000` (PKG_SRC_VERSION, `X*1000000+Y*10000+Z*100`, used in the artifact
  filename). sqlite.org serves files but no directory index, so version
  discovery falls back to Repology/Anitya; the artifact URL is then rebuilt by
  substituting the encoded version inside the exact PKG_SOURCE filename shape.
  When bumping PKG_VERSION the checker must re-encode and write PKG_SRC_VERSION
  in the same edit; a Makefile whose PKG_SRC_VERSION is stale relative to
  PKG_VERSION is inconsistent and gets repaired even without a version bump.
  `sqlite-autoconf-3550000.tar.gz` has SHA-256
  `1d9c4569215c99f8e8e1c4a8aa405a89105de45bb1ce010a6bfba9dfa74049e8` (note:
  sqlite.org publishes SHA3-256 on its download page, OpenWrt uses SHA-256).
  Other PKG_SRC_VERSION transforms: hyphenated dates (quickjs, dot-to-hyphen)
  are derivable; independent upstream versions (lua-bit32) are not and must
  never be auto-written.
- `parted`: plain download directories must be scanned using the exact
  `PKG_SOURCE` filename shape, including compression extension. `parted-3.8.tar.xz`
  has SHA-256 `a2b7811f47b0ddb1f7b1d0aa456f7c1270da70708ce231c2fe054c7199eafa63`;
  do not invent or substitute a `.tar.gz` artifact.
- `sing-box` / apk-invalid upstream versions: apk parses the last `-` in a
  package version as the revision separator, so hyphenated upstream versions
  (`1.15.0-beta.6`, `38.0-rc1`) cannot be written into PKG_VERSION verbatim —
  `apk mkpkg` fails with "package version is invalid".  The checker therefore
  never writes such versions literally.  Two mechanisms:
  (a) Makefiles already using the split pattern (PKG_VERSION derives from
      PKG_REAL_VERSION through a subst chain) get the write redirected to
      PKG_REAL_VERSION, and version comparison runs against PKG_REAL_VERSION
      (`effective_version`) since PKG_VERSION is the mangled form.
  (b) Plain Makefiles get a structural transformation (`introduce_real_version`):
      PKG_REAL_VERSION is inserted carrying the raw upstream version,
      PKG_VERSION becomes a subst chain, every other `$(PKG_VERSION)` reference
      is repointed to PKG_REAL_VERSION (those references are upstream-facing —
      source filename, download URL, ldflags — while the apk-safe value is
      consumed only by packaging metadata), and a variant-aware PKG_BUILD_DIR
      is inserted before the hash line when the Makefile has none (the tarball
      still extracts to a directory named after the REAL version).
  Transformation rules (`src/apk_version.rs`): prerelease keywords
  `-alpha`/`-beta`/`-rc`/`-pre` map to apk's native prerelease suffixes
  (`-beta.6` → `_beta6`, folding the dot), which sort before the bare release;
  non-prerelease hyphens followed by DIGITS become dots
  (`6.12.20-2.0.0` → `6.12.20.2.0.0`) so they sort after; hyphens followed
  by LETTERS are upstream codename suffixes (nDPI `6.1-qubitowl`) that
  apk's grammar cannot encode AT ALL — verified against apk mkpkg: apk
  accepts at most ONE letter attached directly to digits (`6.1a` valid,
  `6.1ab` invalid) and rejects dot-separated alphabetic components
  (`6.1.qubitowl` invalid).  Codename suffixes must be STRIPPED:
  `$(firstword $(subst -, ,$(PKG_REAL_VERSION)))` — ordering is preserved
  because the numeric prefix itself increments across releases.  The dot
  mapping of an alphabetic suffix produces an unbuildable package exactly
  like the original hyphenated version (libndpi production failure,
  0.1.128).  Template-detection pitfall (fixed 0.1.129): once the split
  is in place, the codeload ref expands to the REAL version verbatim
  while PKG_VERSION is the mangled short form — naive pkg_version-based
  detection misfires, treating the upstream codename as a fixed template
  suffix (Custom("${VERSION}-qubitowl")) and then extracting TRUNCATED
  versions from every upstream tag (latest=6.1 instead of 6.1-qubitowl,
  plus phantom outdated=true since a bare version sorts newer than its
  semver-prerelease-looking codename form).  detect_tag_template_with_vars
  therefore applies exact-match precedence: a ref that expands verbatim
  to an alternate VERSION variable (e.g. PKG_REAL_VERSION) is Plain,
  regardless of what pkg_version-based detection produces.  The
  transformation is also applied as a repair when the
  package is up-to-date but its literal PKG_VERSION is itself apk-invalid —
  such a Makefile cannot build at all.  Verified byte-identical against the
  maintainer-fixed net/sing-box Makefile.  Also applied to 3proxy
  (`1.1.0-pre3` → `_pre3` split) as a repair of an up-to-date but
  unbuildable package — hash/artifact untouched, only structure rewritten.
- `libndpi` / codename-suffixed upstream versions: ntop/nDPI tags releases
  like `6.1-qubitowl` — a hyphenated codename suffix that is apk-invalid.
  Not a prerelease keyword, so the transformation maps the hyphen to a dot
  (`6.1-qubitowl` → `6.1.qubitowl`, sorting after the bare release).  The
  declared codeload hash `b2d56b585d5f0196c104ed566e41945b19e9f968842e698daf6b462179b6c962`
  is correct for `libndpi-6.1-qubitowl.tar.gz`; the fix is purely structural
  (REAL_VERSION split), hash untouched.
- `golangX.Y` / go.dev JSON backend: go.dev serves no directory index but
  publishes canonical machine-readable releases at `/dl/?mode=json` with
  per-file sha256 digests — the authoritative hash source (like GitHub API
  asset digests, no download needed).  Two structural constraints: (1) the
  packages are LINE-TRACKING — golang1.27 must never cross into 1.28.x — so
  candidates are constrained to the current major.minor; (2) PKG_VERSION is a
  COMPUTED EXPRESSION of `GO_VERSION_MAJOR_MINOR`/`GO_VERSION_PATCH`/
  `GO_VERSION_RC` (with `PKG_FILE_VERSION` re-encoding `rcN` shapes for the
  filename) — a literal version write would destroy the structure, so the
  backend never offers one; proper writes require modelling the decomposed
  variables.  Implemented since 0.1.122: the backend decomposes the target
  version into (GO_VERSION_PATCH, GO_VERSION_RC) — "1.27.5" → ("5",""),
  "1.27rc2" → ("","2"), bare "1.27" → ("","") — writes them through
  write_go_version_patch/rc, and never touches GO_VERSION_MAJOR_MINOR because
  candidates are line-constrained.  Cross-line versions decompose to None and
  produce no write.
- `vnstat2` / trailing-slash-less download directories: the parser classifies
  plain URLs without a trailing slash as CustomUrl, but many such upstreams
  ARE plain download directories (humdi.net/vnstat serves a full index — the
  server redirects to the slash form).  CustomUrl now attempts a directory
  listing with a normalized trailing slash unless the URL already points at a
  file (archive extension).  The slash normalization is load-bearing:
  url::Url::join replaces the last path segment of a slash-less base, which
  would construct artifact URLs missing the directory component.  Correct
  `vnstat-2.14.tar.gz` SHA-256:
  `8ba2119b3c6f780775135f9c9fa7236867da67e2f93649f1313319b9cf48f87c`.
- `udns`: second zero-change validation of the slash-less CustomUrl rule —
  plain `http://www.corpit.ru/mjt/udns` directory, correct
  `udns-0.7.tar.gz` SHA-256
  `69df35dc42b6d11710ce1abdf4a0e1613feba8fca009f9c9a93d1716926ccac3`.
  Note this upstream is plain HTTP (not HTTPS) — the directory-listing fetch
  must not force TLS.
- `lua-neturl` / version-hash pairing inversion: the Makefile declared
  PKG_REAL_VERSION 1.2-1 with hash `5cbc7386...` — but that digest belongs to
  the NEWER v1.3-1 codeload artifact, not the declared 1.2-1 one (whose real
  digest is `fc4ea1b114125ae821bef385936cd12429485204576e77b6283692bd0cc9b1ab`).
  A botched downgrade or partial sync left version and hash pointing at
  different upstream versions — broken either way since download yields the
  1.2-1 bytes.  Also a split-pattern LuaRocks-style sample: `-1` rock
  revision hyphens are non-prerelease, subst chain maps them to dots.
  Correct resolution was the upgrade path: bump REAL_VERSION to 1.3-1 where
  the pre-existing hash is already right.
- `nmap`: unusual upstream numbering — after 7.99 come 7.991/7.992/7.993,
  which plain numeric component comparison orders correctly (991 > 99) but
  string or semver-naive ordering would not; `7.993` is real and latest.
  Correct `nmap-7.993.tar.bz2` SHA-256
  `270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59`.
- `kcptun` / vanished upstream: xtaci/kcptun was deleted or made private on
  GitHub while the author stays active on sibling repos (kcp-go, smux).
  Repo API, codeload artifact and even the OpenWrt mirror all 404 — the
  package is unbuildable from source, yet anitya still reports 20261127 as
  the latest version.  Before invariant 15 the checker masked this behind the
  anitya fallback and reported "up to date".
- `naiveproxy`: second instance of the version-hash pairing inversion (the
  lua-neturl pattern): Makefile declares REAL_VERSION `148.0.7778.96-5` but
  its hash `945e89a4...` is the digest of the NEWER v154.0.8037.49-5 artifact;
  the declared artifact's real digest is
  `38ef6ca7a236d5dd2c7a23e488358bd4b516d7b023bffd85690a0a019a1c2c5c`.
  Chromium-style four-component versions with a hyphenated patch revision
  (`148.0.7778.96-5`) compare correctly under numeric component ordering.
- `redsocks2` / git-proto mirror-hash verification: PKG_SOURCE_PROTO:=git
  packages have no downloadable artifact — their "artifact" is the
  reproducible mirror tarball OpenWrt generates via DownloadMethod/rawgit
  (clone → checkout → git archive → deterministic metadata → compress), and
  its digest lives in PKG_MIRROR_HASH, not PKG_HASH.  The not-outdated verify
  path originally only looked at PKG_HASH and therefore never validated these
  packages at all; since 0.1.126 it regenerates the tarball through
  download_and_hash_openwrt and flags mismatches.  Correct mirror hash for
  `release-0.72` (custom tag template `release-${VERSION}`):
  `1eb2ccf4bb9a63d187000f00c25fae54379243925cbbf15294f373cae9a7c703`.
- `c-ares`: release ships `.intoto.jsonl` attestation sidecars in addition
  to `.asc` — yet another sidecar family exact-name matching must reject.
  Correct uploaded-asset `c-ares-1.34.9.tar.gz` SHA-256
  `9364b70a12eb59a06830fb488d9357f90100dff0d98b23ea3593a183d43e6f2f`
  (API digest = download measurement = checker retrieval).
- `tailscale` phantom false positive (fixed): the probe URL was built from
  the normalised source_urls (trailing '?' stripped) producing a bogus
  ".../v1.107.0-pre/tailscale-...tar.gz" directory path → 404 → false phantom
  accusation.  Fixed to use raw expanded tokens; see invariant 13.
- `tailscale`: bare `-pre` suffix (no number) — `1.107.0-pre` is a real
  upstream pre-release tag of the not-yet-released 1.107.0, newer than the
  whole stable 1.106.x line.  The repair-path transformation fires on the
  up-to-date but apk-invalid Makefile, subst chain
  `$(subst -pre,_pre,$(PKG_REAL_VERSION))`; hash `d7985c8b...` verified
  correct for codeload `v1.107.0-pre` (top dir `tailscale-1.107.0-pre/`), so
  the transformation is purely structural.  Note: comparison correctly
  treats `1.107.0-pre` as NEWER than `1.106.8` (prerelease of a higher
  minor), and canonicalize turns bare `-pre` into semver `-pre.0`.
- `libwebsockets`: codeload package with non-version tag noise
  (`valgrind-clean` sorts first in the tags API) — discovery must stay with
  version-shaped tags.  Correct codeload `v5.1.0` SHA-256
  `9acbba00aaa9e6178ae09c6f920d95449b527c1417e81d2cdd4103bc6d64d13f`,
  identical to upstream OpenWrt master; the fork's `e43d5932...` matched
  nothing and cost a full mirror-fallback chain (35 MB per attempt) on every
  build.  Large-tarball packages make wrong hashes expensive: each mirror
  attempt downloads the whole artifact before the hash check rejects it.
- `syslog-ng`: second instance of the fuse3 asset-vs-codeload trap — the
  Makefile's `1c74b429...` is the autogenerated codeload digest while the
  declared `releases/download/` URL serves the uploaded asset whose correct
  SHA-256 is `aba5e2d59185974c6fcfa3ea0b9841d51e11d5ed5563809aa2049cb3993db13b`.
  Tags API surface is messy here (v3.5.x maintenance tags sort first) but
  irrelevant: release-asset packages use the releases API, not the tags API.
- `liburing` / half-done manual apk workaround breaks the tag: the packager
  hashed the REAL rc artifact (`liburing-2.16-rc1` codeload, correct digest
  `db75776c`) but wrote `PKG_VERSION:=2.16.rc1` with a DOT to dodge apk
  hyphen rules — the constructed tag `liburing-2.16.rc1` does not exist
  (404), so the package could never download.  This is the anti-pattern the
  REAL_VERSION split solves properly: never rewrite the version string the
  URL is built from.  Correct fix was the 2.16 final upgrade: codeload
  `liburing-2.16` SHA-256
  `6120bdc3e5ee45ac05a55016355524c2532c3de9f62b945132b723ddf0d7604a`.
  Note codeload tarballs of `liburing-X` tags extract to
  `liburing-liburing-X/`, hence the doubled PKG_BUILD_DIR.
- `fuse3` / uploaded release asset vs autogenerated codeload tarball: libfuse
  uploads a real dist asset `fuse-X.Y.Z.tar.gz` to each release AND GitHub
  autogenerates a codeload tarball under the same-looking name — different
  bytes, different hashes.  For 3.18.3: asset = `bcd19582...` (2.58 MB),
  codeload = `a26f46ed...` (1.01 MB).  The Makefile declares the
  `releases/download/` URL, so artifact identity is the asset and the correct
  hash is `bcd19582c5e30f7fe45dd86a5540e998590aa01903afc7ebcbeea6c8ac5421ee`;
  `a26f46ed` in the Makefile was the codeload digest — wrong artifact for the
  declared URL (this was the "fuse/fuse3 bump broke" root cause).
- `php8` / directory-listing backends surface verified digests: php.net
  serves NO directory index (`/distributions/` returns 500), so version
  metadata falls back to Repology/Anitya while artifact identity stays with
  the exact PKG_SOURCE shape.  `verify_hash` computes the digest of the
  downloaded artifact on the not-outdated path — since 0.1.119 that digest is
  no longer discarded but populates `latest_hash_sha256`, so a flagged
  `hash_mismatch` can actually be repaired (previously the correct hash was
  computed and thrown away).  Correct `php-8.6.1.tar.xz` SHA-256:
  `0f10e14e6ba8727db99623ec63f71db63f7057bb64553b6da5b6332673cb95dd`.
- `libjpeg-turbo`: densest binary-installer trap family — one release ships
  Windows `.exe` installers (gcc/vc x x86/x64/arm64), macOS `.dmg` including
  `libjpeg-turbo-ios-X.Y.Z.dmg` with the version in the middle, all sharing
  the exact `libjpeg-turbo-X.Y.Z` prefix, plus `.sig` sidecars.  Correct:
  `libjpeg-turbo-3.2.2.tar.gz` SHA-256
  `6d47c2b56790451c118a7a5d6a905c7a0f0ca51ba7adeaf5321f576d95ed385a`.
- `yaml` (libyaml) / phantom versions and upstream migration: the package
  carried PKG_VERSION 1.1.2 which never existed upstream (libyaml has no 1.x
  series — pyyaml.org 404s), almost certainly written from a wrong metadata
  association.  The declared pyyaml.org download directory is abandoned
  (stalls at 0.2.5) while the real upstream moved to GitHub releases
  (0.2.7, proper dist assets); even anitya's libyaml project lags at 0.2.5,
  and repology mixes PyYAML 6.x versions into the libyaml listing.  Two
  rules follow: (1) when is_newer fires, probe the declared artifact URL —
  a 404 means the version exists nowhere and the Makefile is broken, not
  "locally newer" (phantom_version, surfaced in the report; inconclusive
  probes never accuse); (2) metadata sources are advisory — artifact
  existence is the ground truth.  Correct hash for the GitHub asset
  `yaml-0.2.7.tar.gz`: `0c39256b8be0fc689f5c7bfdea1bc9f3fb1fd648468fd3cc6fd375e09ffb6f13`.
- `shadow`: densest artifact trap family — one release ships
  `shadow-X.tar.xz`/`.tar.gz` dist tarballs plus `shadow-X_src.tar`/
  `_src.tar.gz` (different artifacts sharing the exact name prefix) plus
  `.asc` sidecars for each.  The historical wrong PKG_HASH `d3ba5551...`
  was the digest of `shadow-4.21.1_src.tar.gz` — wrong artifact, right-
  looking prefix.  Correct: `shadow-4.21.1.tar.xz` SHA-256
  `152995040083fff50aab77be76e674efe1dab32958e03deb37f8cbd06efb0e5a`.
- `libpam`: release assets use the upstream project capitalization
  (`Linux-PAM-1.7.4.tar.xz`) which differs from PKG_NAME (`libpam`) — asset
  selection must be driven by the exact PKG_SOURCE filename shape, never by
  PKG_NAME.  `Linux-PAM-1.7.4.tar.xz` has SHA-256
  `c343f85891c6fbdd039599612a63144a4c6ebc1b74cad7cfd1e49315d67c0ab2`;
  `.asc` sidecar present.
- `libcap-ng` / mirror filename collisions: OpenWrt mirrors cache downloads
  by filename only, so a PKG_SOURCE that is a bare version (`v1.0.tar.gz`)
  collides across every project sharing that version — a real case:
  `sources.openwrt.org/v1.0.tar.gz` serves *mktorrent*'s tarball (SHA-256
  `ab1c42a7fc9f...`, 23 KB), not libcap-ng's (279 KB).  Hashing a mirror
  download therefore yields the wrong project's digest, and had that digest
  been written into PKG_HASH the build would have accepted mktorrent and
  compiled it as libcap-ng.  The correct codeload artifact hash is
  `c6d1d1bff16023846300bf73b6b06339a1c0753a9c0557500bc3d71e7764f865`; the
  package fix also renames PKG_SOURCE to include the package name (bytes are
  identical — codeload ignores the filename after `?`).  The checker detects
  this shape (`source_filename_collision_risk`: expanded filename stem is
  exactly the version, optional v prefix) and surfaces a note in the report.
- `protobuf`: release API ordering is not semver ordering; asset filename shapes may
  drop components such as `protobuf-cpp` -> `protobuf`.
- `intel-media-driver`: legacy fixed-width build tags such as `600.0132` must not
  outrank current `26.x` releases.

# Phase 0 Research — libferry v1

Consolidation of the maintainer's research as of 2026-12-11, not new runtime
verification. Proposed parameters are in the spec's Clarifications, pending
review. Exact artifact and policy hashes must be verified at implementation.

## Engine and boundaries

- **Decision:** Rust library + thin CLI, LIEF Rust 1.0.0 behind editing/inspection trait.
- **Rationale:** [Rust spike](../../docs/research/lief-spike-rust.md) validated
  Rust edit APIs corresponding to [Python spike](../../docs/research/lief-spike-python.md):
  ELF needed/SONAME/RUNPATH, Mach-O IDs/load names, standard PE imports.
  LIEF is the only evaluated library with all three parse/edit capabilities.
- **Alternatives:** [Survey](../../docs/research/existing-tools-survey.md):
  wheel-only repairwheel/auditwheel/delvewheel, macOS-only delocate, CMake
  discovery only, arwen (no PE/sign), patchelf (ELF only), parse-only
  goblin/object, platform scripts. None satisfies complete any-host plain-folder
  workflow.
- **Gate:** Rust FFI write returns no error; re-parse each output. ELF re-emits
  many bytes despite identical size; native load all real fixtures.

## PE editing

- **Decision:** Prefer in-place name edits when they fit; explicit LIEF rebuild
  fallback only if supported and verified. Refuse signed edits by default;
  explicit signature-loss consent, no re-signing in v1.
- **Rationale:** Spikes found 111,616-byte growth and .idata relocation even
  for same-length changes; signed rebuild lost Authenticode and left stale
  cert/checksum state. GDAL's existing renamer is a behavioral reference for
  retaining imported symbols, delay imports/export name, minimal editing.
- **Alternatives:** Always rebuild (risk/size), complete custom PE engine
  (scope), platform editor (breaks any-host).
- **Gate:** Neither spike loaded edited PE on Windows; delay imports, export
  names, bound-import behavior not demonstrated. Structural and native
  load tests of both paths are mandatory; unsupported edits fail.

## Mach-O signing and fat files

- **Decision:** apple-codesign 0.29.0 default signing backend; opt-in system
  codesign on macOS; explicit slice set, verify all shipped slices.
- **Rationale:** Rust spike signed from Linux with rcodesign; macOS
  codesign verification and actual GDALVersionInfo load passed. Python
  spike loaded short/long install names. No native tool required by default.
- **Alternatives:** macOS-only codesign, invalid signature preservation,
  Developer-ID signing — conflict with any-host/load/scope respectively.
- **Gate:** Fat and x64 Mach-O untested in spike; header capacity and
  signing verification need fixture coverage. No notarization promise.
  Valid unchanged signatures retained.

## Loader and data policy

- **Decision:** Format-specific static resolvers using explicit roots and
  target data. Canonical RIDs match gdal.netcore. Hard exclude glibc/loader
  and intrinsic API-set/KnownDLL names; UCRT treated as platform runtime on Windows 10+;
  VC redistributable DLLs app-local from explicit redist roots.
- **Rationale:** [GDAL pipeline](../../docs/research/gdal-netcore-current-pipeline.md)
  has three distinct tool-driven discovery mechanisms, duplicated exclusion/
  keep sets, glibc floor 2.35 and VC provenance rules. RUNPATH is not
  inherited; Mach-O path context matters; PE flat loading depends on caller.
- **Alternatives:** Host PATH/LD_LIBRARY_PATH or loader fallback is nonportable;
  hardcode packager exclusions duplicates lists; shipping glibc unsupported.
- **Provenance plan:** derive reviewed architecture-specific snapshots from
  auditwheel 6.8.2 manylinux_2_35 (MIT per survey), delvewheel 1.13.4
  Windows lists (MIT), delocate-style prefixes (BSD-2 per survey), AppImage
  upstream excludelist overlay (revision/licensing still to verify). Record
  upstream URL/revision, original and normalized-data SHA-256, license text,
  notices, changes/rationale. Refuse redistribution without compatible terms.
  AppImage entries reviewed for ABI, not blindly combined. Overrides can
  reconcile GDAL vs manylinux policy but never glibc/loader hard excludes.

## Contracts, rename and layout

- **Decision:** Strict serde TOML v1; independent JSON plan schema v1 containing
  effective policy, source digests and destinations. Host-local plan path
  syntax; target paths explicit. Apply no re-resolution; standalone check.
- **Rationale:** Reviewable audit record, reproducibility, TOML for human
  config and JSON for programmatic use.
- **Alternatives:** Implicit config, discovery inside apply, JSON-only config,
  per-preset app code.
- **Decision:** No rename flat/NuGet/.app/AppDir; JNI internal deps get 16 hex
  SHA-256 suffix from original bytes; expose fixed suffix and per-lib keep
  rules. Public seed/plugin names, VC runtime, unchanged signed PE kept.
  Preserve format ABI version and extension. Conflict fails. Use real files
  dereferencing aliases, not output symlink chains. Extras explicit.
- **Rationale:** GDAL uses -maxrev while keeping wrappers/libgdal/libgomp/
  VC runtime. Public names matter in all ecosystems; JNI resource loaders
  load entry library by public name. Stage dirs, not archives. Explicit
  plugins and PROJ data cannot be inferred from dynamic import metadata.
- **Alternatives:** Always rename (break public APIs), no rename option
  (collision risk), detect arbitrary dynamic loads (not possible statically).

## Build/distribution and acceptance

- **Decision:** Pin tested Rust toolchain; native rustup on macOS plus
  pinned Docker Linux path. Vendor/cache verified prebuilt LIEF per host.
  MIT OR Apache-2.0 and third-party notices incl. linked LIEF/data assets.
- **Rationale:** Rust spike built in rust:1-bookworm arm64 container;
  lief-build prebuilt downloads and LIEF_RUST_PRECOMPILED supported.
  Binary linked LIEF statically but used normal platform runtime deps.
  No Rust host installed; Docker exists. Prebuilt coverage for other
  triples not proven. Audit rather than assert fully static.
- **Acceptance:** Cache v3.13.3.580 present for five RIDs; package
  regression supplements, not replaces vcpkg/build-output parity.
  GDAL CI/tests establish Linux 2.35, ELF/Mach-O uniquely-named load,
  Windows DLL load; add cross-host structural matrix + target native tests.
- **Alternatives:** Synthetic or structural only, uncontrolled network
  download, target-specific host tools; fail constitution.

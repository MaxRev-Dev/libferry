# Implementation Plan: libferry v1 — Native Dependency Bundling

**Branch**: 001-libferry-v1 | **Date**: 2026-12-11 | **Spec**: [spec.md](spec.md)

**Input**: [Specification](spec.md), [constitution](../../.specify/memory/constitution.md),
[design seed](../../docs/design-seed.md) and four reports consolidated in [research.md](research.md).

## Summary

Rust library and clap CLI: statically inspect a target dependency graph, compute
a deterministic versioned plan, stage and verify edits via backend traits, ad-hoc
sign Mach-O, and independently check existing bundles. MVP is flat Linux-arm64
plan/apply/check; then rename, PE/Mach-O/cross-host support, and presets/extras.
Full v1 release requires all five gdal.netcore RIDs and native smoke tests.

## Technical Context

**Language/Version**: Stable Rust 2024 edition; pin tested toolchain/MSRV in setup
after checking dependency compatibility (no Rust installed on host).
**Primary Dependencies**: lief 1.x (start with spike-validated 1.0.0),
apple-codesign (start with 0.29.0), serde, serde_json, toml, clap, SHA-256,
typed error and temporary directory crates; Cargo.lock pins resolutions.
**Storage**: Filesystem, versioned TOML policies/presets/config, JSON plan/reports.
**Testing**: cargo test, compiler-built/small synthetic fixtures, real cached
NuGet binaries, Linux Docker and native Windows/macOS trusted load tests.
**Target Platform**: Linux x64/arm64 glibc ELF, macOS x64/arm64/universal2 Mach-O,
Windows x64 PE. Hosts Linux x64/arm64, macOS x64/arm64, Windows x64.
**Project Type**: Workspace, reusable library crate and thin CLI crate.
**Performance Goals**: Handle a ~40+ library closure per target with bounded
context/slice graph traversal and streaming digest calculation; record real
fixture timings/peak memory as regression baseline, no unsupported latency promise.
**Constraints**: Target-explicit static metadata, no host loader or external
inspection utility; fresh parse after every write; output publication only on
success; deterministic plans and portable signing; pinned release inputs/notices.
**Scale/Scope**: Five baseline RIDs plus universal Mach-O; flat and four built-in
layout presets; custom config presets; no archive creation.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Principle | Pre-research | Post-design evidence (design gate, not implementation result) |
|---|---|---|
| I Library first | Pass | Two crates, [API & CLI contract](contracts/api-cli.md), parity tests. |
| II Static target rules | Pass | Format resolvers, explicit mappings/context; trusted native smoke only in tests. |
| III Plan/apply/check | Pass | [Versioned plan contract](contracts/plan-format.md), digest preflight, staged publication, standalone check. |
| IV Data policies | Pass | [Config contract](contracts/config.md), data assets/provenance, shared policy. |
| V Any-host | Pass | Editing/signing traits, host/target matrix, fat tests; optional native signing only. |
| VI Verify edits | Pass | Fresh parse after each write plus signature validation and invariant comparison. |
| VII Real binaries | Pass | Test-first stories, [quickstart](quickstart.md), five-RID build parity and native gates. |
| VIII Licensing | Pass | Dual licenses, notices, digest-pinned prebuilt/policy inputs, release jobs. |

All eight gates pass at design level; implementation/release remain gated by tests.

## Project Structure

### Documentation (this feature)

- [spec.md](spec.md), [checklists/requirements.md](checklists/requirements.md)
- plan.md, [research.md](research.md), [data-model.md](data-model.md), [quickstart.md](quickstart.md)
- contracts/api-cli.md, contracts/config.md, contracts/plan-format.md
- tasks.md (Phase 2 output)

### Source Code (repository root; future implementation paths)

```text
Cargo.toml                     # workspace; Cargo.lock committed
rust-toolchain.toml
LICENSE-MIT
LICENSE-APACHE
THIRD-PARTY-NOTICES.md
README.md
.gitignore
crates/
├── libferry/
│   ├── Cargo.toml
│   ├── data/
│   │   ├── policies/{linux-gnu,windows,macos,appimage-overlay}.toml
│   │   ├── policies/PROVENANCE.md
│   │   └── presets/{flat,nuget,jni,macos-app,appdir}.toml
│   ├── src/
│   │   ├── lib.rs
│   │   ├── error.rs
│   │   ├── target.rs
│   │   ├── config.rs
│   │   ├── model.rs
│   │   ├── policy.rs
│   │   ├── graph.rs
│   │   ├── layout.rs
│   │   ├── rename.rs
│   │   ├── resolve/{mod,elf,pe,macho}.rs
│   │   ├── backend/{mod,lief,pe_in_place}.rs
│   │   ├── sign/{mod,apple,codesign}.rs
│   │   ├── plan.rs
│   │   ├── apply.rs
│   │   └── check.rs
│   └── tests/
│       ├── contract.rs
│       ├── flat_elf.rs
│       ├── rename.rs
│       ├── cross_target.rs
│       ├── pe.rs
│       ├── macho.rs
│       ├── presets.rs
│       ├── gdal_cache.rs
│       ├── gdal_build_parity.rs
│       └── fixtures/           # sources/build recipes and manifests
└── libferry-cli/
    ├── Cargo.toml
    ├── src/{main,args,render}.rs
    └── tests/cli.rs
ci/
├── Dockerfile
├── lief-artifacts.toml        # host/version/digest manifest
├── prepare-lief.py
├── fixtures.toml              # pinned NuGet package/fixture checksums
├── gdal/{linux.sh,macos.sh,windows.ps1}
└── release.py
docs/
├── usage.md
├── policy-maintenance.md
└── limitations.md
.github/workflows/{ci,release}.yml
```

**Structure Decision**: Cargo workspace packages libferry and libferry-cli
(the latter exposes binary libferry). Library owns data assets (embed at build),
parsing, resolvers, planning, editing/signing orchestration and verification.
CLI depends only on public API. No per-preset procedural branches.
No source files are created in this planning step.

## Phase 0 — Design research

See [research.md](research.md) for decisions, alternatives, evidence and
untested cases. Toolchain/version and exact upstream digests are setup
validation inputs, not guessed facts. The five clarifications are proposed,
pending review; the plan uses them consistently in the meantime.

## Phase 1 — Design and contracts

### Processing flow

1. Validate target/config, explicit roots, seed roles and destination. Load
   effective policy and layout. Inspect seed binary metadata through backend.
   Resolve per-format edges using target rules and loader context. Deduplicate
   aliases, detect cycles, record ordered resolution evidence and reasons.
2. Compute layout and rename map once. Compute relative imports/search paths,
   identity updates, expected post-edit metadata and sign actions; resolve
   conflicts before writing. Include extras, source digests, effective policy.
   Stable ordering; no timestamp/ambient host-derived resolution.
3. Apply validates schema and preflights input digests/destinations; copy to a
   sibling temporary staging directory. Apply only recorded edits, re-parse
   each write versus planned metadata and retained invariants; sign required
   Mach-O after final edit and verify/re-parse. Run check with the effective
   policy. Publish by rename into absent destination only on success; remove
   only staging on failure, never touch sources or existing output.
4. Check independently enumerates binary candidates by header and expected
   native extensions/roles, excludes declared data (which must not hide native
   files), errors on malformed candidates or no native members, and validates
   targets/slices, identities, closure using output-only search plus declared
   system policy, path rules, glibc version needs, Mach-O signatures. Plan-aware
   check also compares membership, expected metadata, data digests. Typed
   diagnostics, never repair. See [data model](data-model.md).

### Resolver boundaries

- **ELF**: Match class/machine/ABI. Resolve path-containing needed entries only
  through target mappings or permitted relative expansion. Emulate RPATH
  inheritance when applicable, direct-only RUNPATH and their precedence;
  explicit target roots replace ambient environment/sysroot defaults. Expand
  supported $ORIGIN/$LIB/$PLATFORM from target context; error on unsupported
  tokens/lookup features. Record first compatible candidate by search order;
  conflicting same-destination closure fails. Parse symbol-version needs
  and update associated version-dependency filenames for renamed libraries;
  verify backend support for version metadata edits rather than assume it.
  Emit per-binary origin-relative RUNPATH, removing stale RPATH/external
  paths. Never bundle glibc/ld.so family.
- **PE**: Case-insensitive target DLL names, required normal/delay imports,
  target architecture. API-set/KnownDLL and UCRT (Windows 10+) from policy; explicit ordered
  redist and search roots, modeled loader directory; no host registry/PATH/
  System32 lookup. Flat closure, caller supplies appropriate loader context.
  Unsupported manifest/SxS or runtime-only search mechanisms fail instead of
  guessing. VC runtime app-local from explicit redist roots, unchanged.
- **Mach-O**: Absolute paths via target mappings/system rules, @loader_path
  relative to importer, @executable_path relative to explicit entry context
  (error if missing), @rpath using ordered loader-chain LC_RPATH expansion.
  Classify required, weak, re-export and upward edges; unresolved weak edge
  warning. Thin target selects matching slice; universal2 requires both
  x64 and arm64 and verifies both at each native destination. No combining
  unrelated thin images to synthesize fat files; conflicts fail. Prefer
  relative @loader_path and/or configured @rpath with relative LC_RPATH;
  preserve public @rpath install IDs on request; drop stale absolute paths.
  Unrepresentable install-name/header edits fail before publication.

This is the supported static subset, not a general runtime loader. Memoize
resolution context per importer/root executable/inherited path chain/slice;
guard cycles. Check uses same rules with only output directories, not build roots.

### Editing and signing backends

- **EditingBackend**: Format-neutral inspect/capability/edit staged paths.
  LIEF parses all formats and edits ELF/Mach-O. Separate in-place PE name
  renamer backend for names that fit; explicit LIEF rebuild fallback only
  when supported and demonstrated. Preserve imported symbols and unrelated
  metadata, verify PE checksums as required. Neither spike validated delay
  imports/export identity or loaded edited PE on Windows; fail unsupported
  edits, test both paths including those identities. Signed PE remains
  unchanged by default; signed edits require recorded explicit consent to
  lose signature; remove invalid certificate state and report loss rather
  than retain stale metadata, no Authenticode re-signing in v1.
  Every write is verified by parsing staged output; LIEF write returns ().
  Never silently fall back after an unverified write.
- **SigningBackend**: apple-codesign default on every host, optional system
  codesign backend on macOS for signing only, portable signature verification
  through apple-codesign. Ad-hoc sign edited or initially unsigned Mach-O
  after last edit, re-parse and validate every shipped slice. Retain valid
  unchanged signatures; reject invalid unchanged signatures. No Developer-ID,
  notarization or whole-app distribution seal/entitlement promise.
- **Shared validation**: Typed capability and verification errors; validate
  source digests as copied, staging destinations and source/output disjointness.
  Reject path escapes, symlink outputs, unsupported inputs, overwrite attempts.
  Backends touch only staging files.

### Presets and policy assets

See [config contract](contracts/config.md). Flat, NuGet, .app and AppDir keep
names; JNI hashes internal deps (keep public entry/plugin names). Data describes
seed/lib/plugin/data destinations, allowed targets, lookup policy, rename rules
and policy IDs. NuGet/JNI use five standard RIDs, .app accepts Mach-O including
universal2, AppDir uses ELF, flat accepts all. One target per absent output;
caller combines staged RIDs for archive creation. Caller supplies Info.plist
and AppRun/desktop/icon via extras when required. PE closure must stay flat.

Pin reviewed policy data derived from research; distinguish hard exclusions
(glibc/loader, Windows API-set and KnownDLL) from soft policy exclusions.
Default Linux floor 2.35; read GLIBC_* version needs rather than raw strings.
Represent SONAME/symlink aliases as one real shipped file. Allow user policy
overrides and explicit redist roots. Review license and exact upstream content
revision/hash before vendoring; no runtime policy downloads.

### Test & acceptance strategy

| Gate | Fixtures / checks | Stage |
|---|---|---|
| Unit + contract | Synthetic/compiled fixtures, malformed/unsupported, missing, cycles, shadowed roots, RPATH/RUNPATH inheritance, target path/case, aliases, plan schema/drift and safe paths | Each story test-first |
| Flat ELF | A→B→C + system edge, relocation to path with spaces, no loader env; standalone check missing/system leak/floor negatives | US1, Linux arm64 Docker |
| Rename | Short/long suffix, hash, keep/public ID, collision, duplicate aliases, all references/identity/version-needs, load | US2 ELF; repeat PE/Mach-O US3 |
| Cross target | All five cached RIDs on every host; thin/fat, malformed/mismatched architecture, signature corruption, long Mach-O names, PE in-place/fallback/signed consent/refusal/normal+delay imports/export identity | US3; native Windows/macOS loads required |
| Presets | Four built-ins + custom, extra plugin recursive closure, exact data bytes, moved output and invalid layout/target | US4 |
| Real GDAL packages | Pin v3.13.3.580 all five RIDs, choose entry libs/wrappers and explicit extras, compare expected transformed membership and dependency metadata; native smoke | US1 ELF then US3 matrix, extras fully validated US4 |
| GDAL build parity | vcpkg/GDAL/PROJ build outputs and corresponding legacy baseline per RID; configure GDAL roots, -maxrev, keep exceptions, glibc 2.35, VC redist, explicit data/plugins; diff native file lists/needed/import/identity tables; review every difference | Mandatory SC-007 release gate |
| Native load | Linux Docker x64/arm64 at glibc floor, no LD_LIBRARY_PATH, GDAL wrap/PROJ/version, tools with appropriate consumer context; macOS x64/arm64 signature + GDAL load without DYLD overrides; Windows x64 LoadLibrary and existing uniquely-named DLL tests | Native matrix |

Local cache confirmed: ~/.nuget/packages/maxrev.gdal.*runtime*/3.13.3.580
contains all five runtimes/<rid>/native dirs. Cached packages are older than
current pipeline's suffix naming; use them for real editing tests, not as
proof of build-output parity. Never edit NuGet cache; stage temporary copies.
CI restores explicit version and verified hashes or uses authorized cache,
fails required gates if fixture missing; never silent skip. No upstream binary
commits. Native independent verification tools are test oracles only.

### Toolchain, CI and release

Host macOS arm64 has no Rust toolchain; install rustup/stable during
implementation, record tested version/MSRV in rust-toolchain.toml. Docker
fallback: ci/Dockerfile based on spike-tested rust:1-bookworm image, pin exact
tag/digest; build/test linux-arm64 locally, x64 via amd64 runner/image. Linux
Docker does not produce native macOS/Windows CLI. Use locked Cargo builds.

CI native jobs Linux x64/arm64 (Docker load at Ubuntu 22.04/glibc 2.35 or
equivalent), macOS x64/arm64, Windows x64. Each fmt/check/clippy/build/test
and structural plan/apply/check all five target RIDs, plus matching native
load. Use native runners or validated actual target-architecture execution,
record exact runner. No skipped required leg. Real build-output parity and
gdal.netcore existing smoke harness run all five RIDs before release, distinct
from packaged fixture regression.

LIEF: pin lief 1.0.0 plus matching host prebuilt in manifest with SHA-256,
source and licenses; fetch/verify once before compile, cache by triple,
toolchain/version/digest/Cargo.lock. Set LIEF_RUST_PRECOMPILED to verified
artifact following spike; release compile from prepared artifacts without
uncontrolled network downloads. Missing prebuilt: pinned source-build and
validate, or block that release leg. Package self-contained CLI executables
with statically linked LIEF, audit/document actual OS dynamic runtime deps
(spike still used libstdc++/libgcc/etc.); no external LIEF installation.
Release artifacts for five hosts with checksums, both license texts/notices,
tested matrix and limitations; Cargo library + CLI, GitHub releases and
Homebrew formula after verification and maintainer authorization. Additional
package wrappers later. Document reproducible source builds.

**Post-design gate**: constitution checks pass. PE native load, fat Mach-O,
prebuilt coverage and full GDAL parity remain explicit implementation/release
gates, not claims of completed testing.

## Complexity Tracking

No constitution violations. Two crates, format-specific resolvers and two PE
edit paths implement required reuse, loader semantics and minimal verified
editing without duplicated ecosystem-specific code.

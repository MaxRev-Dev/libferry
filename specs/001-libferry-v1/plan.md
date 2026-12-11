# Implementation Plan: libferry v1 — Native Dependency Bundling

**Branch**: 001-libferry-v1 | **Date**: 2026-12-11 | **Spec**: [spec.md](spec.md)

**Input**: [Approved specification](spec.md), [constitution v2.0.0](../../.specify/memory/constitution.md),
[design seed](../../docs/design-seed.md), and [research](research.md).
The approved YAGNI amendments below supersede earlier seed suggestions.

## Summary

Build a Rust library and thin clap CLI: discover using target loader rules,
emit a deterministic JSON plan, copy/edit/re-sign in a temporary sibling
directory, re-parse and check, then rename to the absent output path.
Deliver flat Linux-arm64 core first, rename second, PE/Mach-O and any-host
support third, then four data presets and explicit extras.

## Technical Context

- **Language**: Rust stable 1.100.1, edition 2024; installed on macOS using
  Homebrew rustup. Pin rust-toolchain.toml and commit Cargo.lock.
- **Dependencies**: lief 1.x (start with 1.0.0), apple-codesign 0.29.0,
  serde/serde_json/toml, clap, SHA-256, a temporary-directory utility.
  Use lief-build's normal prebuilt download and CI build cache.
- **Storage**: Local files, TOML v1 config/presets/policies, JSON plan v1.
- **Hosts/targets**: linux-x64, linux-arm64 (glibc), osx-x64, osx-arm64,
  win-x64. Every host can process any of the five targets. Select one
  requested architecture from fat Mach-O inputs; emit thin output only.
- **Tests**: Focused fixture tests, a few CLI end-to-end tests, optional
  cached GDAL integration tests, native load tests on each CI runner.
  Docker is available for local Linux arm64 tests.
- **Scale**: Typical GDAL closure (~40+ libraries) using straightforward
  graph traversal; no performance framework or speculative extensibility.
- **Constraints**: Never execute inspected binaries or use host loader /
  inspection utilities; explicit search roots, verify each binary write,
  portable signing, immutable inputs, fail instead of guessing.

## Constitution Check

| Principle | Before research | After design |
|---|---|---|
| I Library first | Pass | library owns workflow; CLI translates flags |
| II Static resolution | Pass | format resolvers, target roots, no host loader |
| III Plan/apply/check | Pass | [plan contract](contracts/plan-format.md), digests, temp sibling, standalone check |
| IV Data policies | Pass | [config contract](contracts/config.md), literal layouts and vendored policy |
| V Any-host | Pass | editing/signing traits; single chosen Mach-O architecture |
| VI Verify edits | Pass | fresh parsing, signing verification, final check |
| VII Real tests | Pass | focused test-first cases, cached GDAL optional, native CI and comparison script |
| VIII Distribution | Pass | dual license/notices, lief-build cache, five-host release checksums |

Design gates pass; runtime validation remains implementation work.

## Project Structure

### Documentation (this feature)

spec.md, plan.md, research.md, data-model.md, contracts/ (api-cli.md,
config.md, plan-format.md), quickstart.md, tasks.md, checklists/requirements.md.

### Source Code (future implementation paths)

```text
Cargo.toml
Cargo.lock
rust-toolchain.toml
.gitignore
README.md
LICENSE-MIT
LICENSE-APACHE
THIRD-PARTY-NOTICES.md
crates/
├── libferry/
│   ├── Cargo.toml
│   ├── data/
│   │   ├── policies/{linux-gnu,windows,macos,appimage-overlay}.toml
│   │   └── presets/{flat,nuget,jni,macos-app,appdir}.toml
│   ├── src/
│   │   ├── lib.rs
│   │   ├── model.rs      # target, errors, metadata, plan, report
│   │   ├── config.rs     # TOML, policy, preset selection
│   │   ├── resolve.rs    # shared graph traversal
│   │   ├── resolve/{elf,pe,macho}.rs
│   │   ├── backend.rs    # EditingBackend and LIEF implementation
│   │   ├── pe_edit.rs    # in-place PE name edits
│   │   ├── sign.rs       # SigningBackend and apple-codesign
│   │   ├── plan.rs       # discovery, layout, rename and edit decisions
│   │   ├── apply.rs
│   │   └── check.rs
│   └── tests/
│       ├── contract.rs
│       ├── elf.rs
│       ├── rename.rs
│       ├── pe.rs
│       ├── macho.rs
│       ├── presets.rs
│       ├── gdal.rs
│       └── fixtures/{build.sh,binaries/}
└── libferry-cli/
    ├── Cargo.toml
    ├── src/main.rs
    └── tests/cli.rs
scripts/compare-gdal.py
docs/{usage,policies}.md
.github/workflows/{ci,release}.yml
```

**Structure Decision**: Cargo workspace library libferry and libferry-cli
package (binary libferry). Put shared structs and errors together; keep
layout/rename logic in planning, policies in config, graph in resolver.
Only the two required backend traits; no plugin registry or framework.
Paths are a starting layout, not a demand for empty modules.

## Phase 0 — Research

[research.md](research.md) summarizes the prior LIEF/loader/packaging spikes and
limits. All five clarifications are accepted in the amended spec. Native
Windows loading, fat input selection and specific unsupported LIEF edits
remain test gates, not reasons to expand architecture.

## Phase 1 — Design

### Core flow

1. Load strict TOML preset → config file → CLI flags. Select one RID; validate
   seeds, ordered roots, mappings and output. Use LIEF metadata to find
   transitive dependencies through a format resolver and shared visited graph;
   classify system edges from vendored policy. Resolve aliases to actual files,
   report missing required imports and conflicting destinations.
2. Compute names, literal preset destinations and relative references once.
   Plan records input paths/SHA-256, destinations, resolved/excluded edge
   decisions, required edits, signing and effective policy. Sort consistently;
   no timestamps. The plan is read-only except writing its JSON artifact.
3. Apply refuses existing output, unsupported plan/malformed paths and stale
   input SHA-256. Copy into a temporary sibling directory, verify copied bytes
   match the plan and perform only recorded edits. Re-parse after every write; compare intended changes and
   retained import/symbol/architecture invariants. Sign changed/unsigned
   Mach-O, verify; run the same check on staged files, then rename the
   directory to output. On error discard that temp directory. Never edit input.
4. Check independently parses existing native files, validates closure from
   output paths only and shared system policy, glibc floor, relative
   references, matching identities and Mach-O signatures. Reject malformed
   native members or empty native closure; no repair or saved plan required.

### Loader-specific logic

- ELF: match architecture/ABI, read DT_NEEDED/SONAME and RPATH/RUNPATH; model
  inherited RPATH and direct RUNPATH, target tokens and explicit roots.
  Resolve path-containing dependencies only in declared target context.
  Update version-dependency filenames if renamed; verify backend support.
  Use per-file origin-relative DT_RUNPATH, remove stale RPATH/build paths.
  Check GLIBC_* version requirements; never ship glibc/ld.so family.
- PE: case-insensitive import names, required normal/delay imports; explicit
  root order and loader directory, API-set/KnownDLL and UCRT policy (Windows
  10+), VC runtime from explicit redist roots. All closure binaries flat
  next to loading binary. No implicit host PATH/registry/System32.
- Mach-O: inspect the single requested architecture in thin/fat files;
  resolve @loader_path, @executable_path (explicit executable context),
  @rpath using loader-chain LC_RPATH, mapped absolute paths or system
  prefixes. Required/re-export/upward edges resolved; absent weak edge warns.
  Extract requested matching slice for fat inputs. Rewrite load names/IDs,
  drop obsolete absolute paths; use relative @loader_path or @rpath with
  matching relative LC_RPATH. Fail unrepresentable edits/header limits.
- All: memoize importer/loader context only as needed for loader semantics,
  guard cycles, reject unsupported runtime-only mechanisms and conflicting
  resolutions. One graph for one target, no fat output or per-slice graph.

### Backend design

EditingBackend inspects normalized metadata, checks capability, applies
requested edits to staged files. LIEF implements all formats; PE uses
in-place name edits that fit; for longer names append a small read-only
`.dllname` section or use zero-filled padding of a read-only data section
when appending is blocked. Only then fall back to LIEF rebuilding if
supported. Test all edit paths on Windows. Retain imported symbols and
unrelated metadata; verify normal/delay-import and export identity changes,
checksum where needed.
Signed PE copied byte-identically or edited only with explicitly recorded
signature-loss consent; never leave stale certificate state. No Authenticode
re-signing. If a requested edit cannot be verified, fail.

SigningBackend has one implementation: apple-codesign. Ad-hoc sign altered
(including extracted fat inputs) or unsigned thin Mach-O, verify signature
and re-parse; valid unchanged signatures may remain. No native signing tool,
Developer-ID signing, notarization or whole-app seal.

LIEF write returns no error; re-parse each result. No extra staging machinery,
backups, per-transaction state or edit retry/fallback after failed verification.

### Data and presets

See [config contract](contracts/config.md): strict TOML, literal target-specific
role directories, no interpolation. Flat defaults to no rename, as do NuGet,
macOS .app and AppDir; JNI hashes internal libraries. Fixed suffix/hash and
keep patterns preserve public entries and runtimes. Explicit data files copied
unchanged, plugin files are further seeds. NuGet/JNI and flat support five
RIDs; .app Mach-O, AppDir ELF. Consumer assembles archives and supplies
Info.plist/AppRun or resources as extras.

Vendor reviewed snapshots of auditwheel manylinux_2_35, delvewheel Windows,
macOS system prefixes and AppImage overlay. Document exact upstream sources,
versions/revisions, source hashes and licenses in docs/policies.md; retain notices. Use
the same effective rule set for planning/check; non-overridable glibc/loader
and API-set/KnownDLL exclusions, user overrides for soft rules. Default
glibc floor 2.35, configurable. No runtime fetching.

## Tests, CI and release

- Use **one small fixture generator**: tests/fixtures/build.sh generates
  tiny trusted binaries for all five RIDs once using zig cc cross targets,
  with macOS lipo for a fat input. Commit a handful of small fixture binaries, so normal
  CI/tests need neither Zig nor binutils. Keep generator and fixtures in one
  directory; no per-format recipe system. Include a runnable chain and
  short/long name edit cases; use the same fixtures in all stories.
- Write focused tests per story (missing dep, stale plan, exclusions,
  relative paths, rename/keep, PE load, Mach-O selected slice/signing, preset
  layout and extras). A few CLI plan/apply/check smoke tests suffice.
- Integration tests read ~/.nuget/packages/maxrev.gdal.*runtime*/3.13.3.580
  on local host (all five available). Copy to temp; absent package is a clear
  reported skip (run GDAL tests with --nocapture); never modify the cache.
  Test PE signed-input refusal/consent and use actual signed cache fixtures
  when available. Test format metadata and rename against real libraries. No fixture manifest/hash acquisition.
- .github/workflows/ci.yml uses five native jobs: Linux x64/arm64, macOS
  arm64/x64, Windows x64. Locked fmt/clippy/test/build; run native trusted
  load fixtures on matching architecture (PE Windows load includes both
  supported edit paths). Linux CI loads natively; local Docker arm64 is
  available. Focused cross-format static tests on each host, not a full
  host × GDAL matrix. Optional cache tests skip clearly.
- One scripts/compare-gdal.py (read-only LIEF Python metadata inspection) compares
  given libferry output and package directory file lists and dependency names
  (DT_NEEDED, install names, imports); prints differences. Usage page explains
  running it and existing GDAL smoke tests for the five RIDs. Maintainer
  supplies real build/package outputs when available; no upstream build automation.
- .github/workflows/release.yml builds five native CLI artifacts with
  checksums, license texts and third-party notices after CI passes. Ordinary
  lief-build download and CI cache; no separate artifact preparation or
  reproducibility audit. Library crate built from workspace source.

**Post-design gate**: Constitution aligned; all real load and edit
verification remain implementation tests.

## Complexity Tracking

None. Keep the four stories, three public operations, two backend traits,
five targets, and data-only policies/presets; defer anything else.

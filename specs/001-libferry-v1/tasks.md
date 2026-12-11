# Tasks: libferry v1 — Native Dependency Bundling

**Input**: [spec](spec.md), [plan](plan.md), [research](research.md),
[data model](data-model.md), [contracts](contracts/), [quickstart](quickstart.md).

Write focused tests first and demonstrate failures before implementation.
Use the same tiny trusted fixtures throughout. Each phase is a usable
increment; earlier phases must remain green. Paths are repo-relative;
[P] marks independent tasks in the same wave.

## Phase 1: Setup

- [x] T001 Pin Rust 1.100.1 in rust-toolchain.toml (already installed on macOS via Homebrew rustup); set PATH as documented, no installation task.
- [x] T002 [P] Document macOS host PATH, optional local LIEF override and local linux/arm64 Rust Docker test command in docs/usage.md (Docker already available; CI loads natively).
- [x] T003 [P] Create Cargo.toml, crates/libferry/Cargo.toml and crates/libferry-cli/Cargo.toml with minimal crate entry points in crates/libferry/src/lib.rs and crates/libferry-cli/src/main.rs; edition 2024, dependencies from plan; generate Cargo.lock and build using normal lief-build.
- [x] T004 [P] Add .gitignore, LICENSE-MIT, LICENSE-APACHE and initial THIRD-PARTY-NOTICES.md including LIEF and vendored data notice requirements.
- [x] T005 [P] Create one crates/libferry/tests/fixtures/build.sh using zig cc cross targets and macOS lipo to generate small trusted ELF, PE and Mach-O fixtures for all five RIDs (include runnable dependency chain and fat input); commit in crates/libferry/tests/fixtures/binaries/ so CI does not require Zig/lipo. No fixture manifests or per-format frameworks.

**Checkpoint**: Workspace builds, shared tiny binaries available.

## Phase 2: Foundational

- [x] T006 Write failing focused config/plan contract tests in crates/libferry/tests/contract.rs (five RIDs, schema versions/unknown fields, merge precedence, deterministic order and invalid path rejection).
- [x] T007 Implement target, metadata, plan and error/report structs with strict serde JSON in crates/libferry/src/model.rs (FR-002/005/017).
- [x] T008 Implement TOML parsing and preset → config → CLI merge, target/path mapping, policy rule data and literal flat preset in crates/libferry/src/config.rs and crates/libferry/data/presets/flat.toml (FR-002/004/015).
- [x] T009 Define EditingBackend and SigningBackend in crates/libferry/src/backend.rs and crates/libferry/src/sign.rs; expose minimal public types/modules from crates/libferry/src/lib.rs (FR-001/012/014).
- [x] T010 Run focused contract tests for crates/libferry/tests/contract.rs, validate configuration and plan serialization; stale digest tests are in US1.

**Checkpoint**: Shared model, strict config and plan contract ready.

## Phase 3: US1 — Produce and verify a relocatable flat bundle (P1, MVP)

**Independent Test**: Linux-arm64 A→B→C + system edge, byte-identical plans,
apply, move output, standalone check, native trusted fixture load at glibc floor.

### Tests first

- [x] T011 [P] [US1] Add failing ELF fixture workflow tests in crates/libferry/tests/elf.rs: recursive closure/cycle, RPATH/RUNPATH and ordered roots, aliases, system exclusion, target mismatch/floor, missing dependency, relative lookup and native load (use matching Linux fixture on x64/arm64); stale plan, unsafe path/conflict, existing output and bad write must fail without source mutation.
- [x] T012 [P] [US1] Add a few failing CLI end-to-end plan/apply/check and negative exit tests in crates/libferry-cli/tests/cli.rs; assert deterministic plan and standalone check.

### Implement

- [x] T013 [P] [US1] Implement LIEF ELF inspect and relative-path edit support in crates/libferry/src/backend.rs (DT_NEEDED/SONAME, RPATH/RUNPATH, versions; fresh-parse validation) (FR-007/012).
- [x] T014 [P] [US1] Vendor reviewed auditwheel-derived glibc/standard-runtime policy in crates/libferry/data/policies/linux-gnu.toml; hard glibc/loader exclusion, floor 2.35, soft overrides in crates/libferry/src/config.rs; document source/revision/hash/license in docs/policies.md (FR-004/007).
- [x] T015 [US1] Implement shared recursive graph traversal and ELF resolver in crates/libferry/src/resolve.rs and crates/libferry/src/resolve/elf.rs: loader-context ordering, explicit roots, target compatibility, system edge reasons, cycles and alias handling (FR-003/004/007).
- [x] T016 [US1] Implement deterministic flat planning in crates/libferry/src/plan.rs with canonical names, conflicts, relative RUNPATH, sources/SHA-256, edge/edits and effective config (FR-005/007).
- [x] T017 [US1] Implement standalone ELF check in crates/libferry/src/check.rs: output-only resolution, leaked system libs, glibc floor, identities, malformed/empty bundle (FR-013).
- [x] T018 [US1] Implement temp sibling copy/edit/verify/check/rename in crates/libferry/src/apply.rs: reject stale hashes (check copied bytes before edits), existing output, unsafe paths and mismatches; clean temp on failure (FR-006/012).
- [x] T019 [US1] Expose core functions in crates/libferry/src/lib.rs, wire clap commands and diagnostics in crates/libferry-cli/src/main.rs; run contract, CLI and ELF tests including relocated trusted load using local Docker on macOS (FR-001/017; SC-001/002/006).

**Checkpoint**: Flat ELF plan/apply/check works and fixture loads after relocation.

## Phase 4: US2 — Avoid in-process library name collisions (P2)

**Independent Test**: On ELF fixture keep entry A, suffix/hash B/C, verify
references, library identity and version records, then load moved bundle.

- [x] T020 [US2] Add failing suffix/hash/no-rename, keep and collision tests in crates/libferry/tests/rename.rs with versioned names and source digest hash; use existing fixture load (FR-011).
- [x] T021 [US2] Implement rename map and config in crates/libferry/src/{plan,config}.rs; fixed suffix, original SHA-256 first 16 hex, keep patterns/entry names, rewrite every affected edge and identity (FR-005/011).
- [x] T022 [US2] Verify LIEF support for ELF version-dependency edits and implement all needed name/identity/version changes and fresh parse in crates/libferry/src/backend.rs; validate disk/identity consistency in crates/libferry/src/check.rs (FR-007/012/013).
- [x] T023 [US2] Wire CLI rename flags in crates/libferry-cli/src/main.rs and run crates/libferry/tests/rename.rs including trusted native Linux load; retain no-rename regression (SC-003).

**Checkpoint**: Rename works on ELF, ready to extend PE/Mach-O.

## Phase 5: US3 — Bundle foreign targets from one build host (P2)

**Independent Test**: Foreign-host PE and Mach-O plan/apply/check; choose
matching architecture from fat Mach-O input, sign thin output; matching
native loads (PE Windows all editor paths). Cached GDAL tests run if present.

### Tests first

- [x] T024 [P] [US3] Write failing crates/libferry/tests/pe.rs cases for normal/delay imports and export identity, case-insensitive matching, system/VC redist, short/long name edits, symbol/checksum preservation, signed-input refusal/consent and cross-host preparation; Windows native LoadLibrary for all edit paths.
- [x] T025 [P] [US3] Write failing crates/libferry/tests/macho.rs cases for loader/executable/rpath context, selected slice of fat inputs and mismatch, weak warning, install-name rename, ad-hoc verify and unsigned/invalid checks; native selected-arch load.
- [x] T026 [P] [US3] Add crates/libferry/tests/gdal.rs integration tests reading cached 3.13.3.580 NuGet runtime directories for five RIDs, focused actual metadata/edit/check including signed PE refusal/consent when signed fixture available; emit clear skip if packages absent and run GDAL tests with --nocapture; never modify cache.

### Implement

- [x] T027 [P] [US3] Vendor Windows/macOS policies in crates/libferry/data/policies/{windows,macos}.toml, including API-set/KnownDLL/UCRT/VC redist and system path rules; update crates/libferry/src/config.rs and source/revision/hash/license in docs/policies.md (FR-004).
- [x] T028 [P] [US3] Extend crates/libferry/src/backend.rs LIEF inspection and Mach-O edit/thin extraction support; verify PE normal/delay imports/export identity support and record safe supported fallback, preserve metadata and selected architecture (FR-008/009/012).
- [x] T029 [US3] Implement fitting PE name edits, append a small read-only name section or use read-only section padding for longer names in crates/libferry/src/pe_edit.rs, with last-resort supported LIEF rebuild in crates/libferry/src/backend.rs; enforce signature-loss consent, preserve symbols/checksum and reject unsupported edits (FR-009/012).
- [x] T030 [P] [US3] Implement PE and Mach-O target resolvers in crates/libferry/src/resolve/{pe,macho}.rs with explicit loader rules, case/arch semantics, target paths, weak warnings and no ambient host lookup (FR-003/008/009/014).
- [x] T031 [P] [US3] Implement apple-codesign only in crates/libferry/src/sign.rs; ad-hoc sign modified/unsigned Mach-O and verify resulting signature on any host (FR-010).
- [x] T032 [US3] Integrate format dispatch, per-target rename/ID/path decisions, planned PE backend and sign actions in crates/libferry/src/{resolve,plan,apply,check}.rs; verify edits/architecture/signatures and standalone PE/Mach-O check; add redist and signature consent args in crates/libferry-cli/src/main.rs (FR-001/005/006/008–014/017).
- [x] T033 [US3] Add one .github/workflows/ci.yml matrix: native Linux x64/arm64, macOS arm64/x64, Windows x64; normal lief-build download + CI cache, locked fmt/clippy/build/test, matching native load incl. Windows real PE load, display optional GDAL skips with --nocapture (SC-003/004/006).
- [x] T034 [US3] Run focused tests in crates/libferry/tests/{pe,macho,gdal}.rs, native matching trusted loads and verify all CI matrix legs before release; document known unsupported edit limits in docs/usage.md (SC-003/004/006/007).

T034 local scope is complete and documented in [usage.md](../../docs/usage.md).
The maintainer explicitly deferred native Windows loading to CI because no
remote exists yet. Actual execution of all five CI legs remains a required
pre-release gate; the local checkpoint does not claim those legs have passed.

**Checkpoint**: All-format core, rename and thin Mach-O signing tested across
hosts; Windows loads are a required native gate.

## Phase 6: US4 — Stage package and app directory layouts (P3)

**Independent Test**: Stage four built-in and custom presets with selected
target libraries/plugins and data, move output and check layout/closure.

- [x] T035 [US4] Add failing crates/libferry/tests/presets.rs for built-ins/custom, literal target paths, rename defaults, user overrides, extra plugin recursion and correct data bytes, moved output and unsupported layouts (FR-015/016).
- [x] T036 [P] [US4] Add crates/libferry/data/presets/{nuget,jni,macos-app,appdir}.toml with literal directories keyed by RID; no template engine (FR-015).
- [x] T037 [P] [US4] Add AppImage soft-exclusion overlay to crates/libferry/data/policies/appimage-overlay.toml and document provenance in docs/policies.md (FR-004/015).
- [x] T038 [US4] Complete custom preset/config and explicit extra mappings in crates/libferry/src/{config,plan,resolve,apply,check}.rs: literal layout, relative references per native dir, flat PE, plugin seeds, data copy and conflicts; wire --preset/--config in crates/libferry-cli/src/main.rs (FR-013/015/016).
- [x] T039 [US4] Run crates/libferry/tests/presets.rs plus CLI smoke tests, move/check all four built-ins and custom example; verify native trusted fixture loads and exact data bytes (SC-005).

**Checkpoint**: Data presets and custom config cover both audiences, no
archive machinery.

## Phase 7: Polish and release

- [x] T040 Create scripts/compare-gdal.py (read-only Python LIEF) to compare a supplied output and package directory file lists and DT_NEEDED/install names/imports, printing differences; test on trusted folders; document running it and upstream native smoke tests in docs/usage.md. No input acquisition/pinning (SC-007).
- [x] T041 [P] Complete README.md, docs/usage.md and docs/policies.md with library/CLI usage, supported targets, preset examples, limits and policy update process; finish THIRD-PARTY-NOTICES.md including LIEF and vendored policies (FR-001/014/015/017/018).
- [x] T042 Add one .github/workflows/release.yml to build five native CLI artifacts using lief-build download + CI cache, include licenses/notices and SHA-256 checksums; no automatic release publication without maintainer approval (FR-018/SC-008).
- [x] T043 Run final cargo fmt/clippy/test/build locked, validate specs/001-libferry-v1/quickstart.md and release packaging; record CI native load evidence, checksums and any optional GDAL skips in docs/usage.md; use comparison script with supplied GDAL output if available (SC-001–008).

T043's local checkpoint is documented in [usage.md](../../docs/usage.md).
The required hosted five-runner CI, native Windows loads, remaining native
upstream smoke tests and release artifacts remain pre-release gates.

## Execution order

Setup → foundation → US1 → US2 → US3 → US4 → polish. In each story,
start with red tests; use normal locked builds and verify at checkpoints.
US1 is the MVP, but all four stories required for v1. No per-format framework,
unnecessary parallel work or extension points.

Parallel waves (only after preceding prerequisites):
- Setup T002–T005 after T001; T003 establishes Cargo before any library work.
- US1 T011/T012 then T013/T014, before sequential T015–T019.
- US2 sequential.
- US3 T024–T026; T027/T028 after tests, T029 after T028; T030/T031 after T027–T029,
  then integrated T032–T034.
- US4 T035 then T036/T037 and T038→T039.
- Polish T040→T041→T042→T043.

## Requirements and success traceability

| Requirement | Implementation | Focused test / verification |
|---|---|---|
| FR-001 | T009 T019 T032 T041 | T012 T019 |
| FR-002 | T007 T008 T015 | T006 T011 |
| FR-003 | T015 T030 T032 | T011 T024 T025 |
| FR-004 | T014 T027 T037 | T011 T024 T035 |
| FR-005 | T007 T016 T021 T032 | T006 T012 T019 |
| FR-006 | T018 T032 | T011 T012 T019 |
| FR-007 | T013 T015 T016 T022 | T011 T020 T023 |
| FR-008 | T028 T030 T032 | T025 T034 |
| FR-009 | T029 T030 T032 | T024 T026 T034 |
| FR-010 | T031 T032 | T025 T034 |
| FR-011 | T021 T022 T032 | T020 T024 T025 |
| FR-012 | T013 T018 T022 T028 T029 T032 | T011 T024 T025 |
| FR-013 | T017 T022 T032 T038 | T011 T024 T025 T035 |
| FR-014 | T028 T030 T031 T032 | T024 T025 T026 T034 |
| FR-015 | T008 T036 T038 | T035 T039 |
| FR-016 | T038 | T035 T039 |
| FR-017 | T007 T019 T032 T041 | T012 T019 |
| FR-018 | T004 T041 T042 | T043 |
| SC-001 | T015 T016 T018 | T011 T019 |
| SC-002 | T007 T016 T018 | T011 T019 |
| SC-003 | T021 T022 T029 T032 | T023 T024 T025 T034 |
| SC-004 | T028 T030 T031 T032 T033 | T024 T025 T034 |
| SC-005 | T036 T037 T038 | T035 T039 |
| SC-006 | T017 T032 | T011 T024 T025 T034 |
| SC-007 | T026 T040 | T034 T040 T043 |
| SC-008 | T041 T042 | T043 |

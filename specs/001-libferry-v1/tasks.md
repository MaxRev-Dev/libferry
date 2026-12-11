# Tasks: libferry v1 — Native Dependency Bundling

**Input**: [spec](spec.md), [plan](plan.md), [research](research.md),
[data model](data-model.md), [contracts](contracts/), [quickstart](quickstart.md).

**Tests**: Mandatory test-first (constitution VII). Establish failing fixture
or contract assertions before implementing each capability. Exercise native
trusted load gates, not just structural checks. All tasks are pending;
no source code was written by planning.

**Organization**: One phase per prioritized story; earlier story checkpoints
provide the shared workflow for subsequent independently testable increments.

**Format**: - [ ] Tnnn [P?] [USn?] Description with exact paths.
[P] means parallel with other tasks in the indicated wave after prerequisites;
otherwise execute in order. FR/SC numbers reference spec. Paths repo-relative.

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Establish native and container build paths, workspace, basic legal
and build fixtures. No production workflow yet.

- [ ] T001 Establish macOS host rustup/stable setup, select initial toolchain in rust-toolchain.toml, and document setup in docs/usage.md (no implicit global install without authorization; finalize tested pin/MSRV at T008).
- [ ] T002 [P] Create pinned bookworm Rust Docker build/test path in ci/Dockerfile for linux-arm64/x64.
- [ ] T003 [P] Create root Cargo.toml and crates/libferry/Cargo.toml, crates/libferry-cli/Cargo.toml with library/CLI separation, edition 2024, deps from plan, crate skeletons in crates/libferry/src/lib.rs and crates/libferry-cli/src/main.rs; commit Cargo.lock after compatible toolchain established.
- [ ] T004 [P] Set up .gitignore for build outputs, scratch fixtures, local caches and reports.
- [ ] T005 [P] Create LICENSE-MIT, LICENSE-APACHE and initial THIRD-PARTY-NOTICES.md, including linked LIEF/redistributed data notice requirements (FR-018).
- [ ] T006 Pin and verify LIEF artifacts per host triple in ci/lief-artifacts.toml and implement ci/prepare-lief.py using verified local LIEF_RUST_PRECOMPILED; validate prepared offline/cached build, document missing prebuilt/source-build gate (depends T001–T003).
- [ ] T007 Set up ci/fixtures.toml and crates/libferry/tests/fixtures/ fixture manifests/build recipes; pin five v3.13.3.580 NuGet runtime packages and verified hashes; obtain immutable copies from local cache or CI restore; preserve source bytes.
- [ ] T008 Build both workspace crates natively or via ci/Dockerfile, validate locked dependencies and formatting, finalize tested rust-toolchain.toml/MSRV and document exact commands in docs/usage.md (T001–T007).

**Checkpoint**: Workspace builds and verified fixture inputs available; no
assumption that all native release hosts have been tested yet.

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Shared typed model/config/diagnostics and backend interfaces.
No complete bundling workflow until Phase 3.

### Tests (red first)

- [ ] T009 Write strict target/config tests in crates/libferry/tests/contract.rs (RID/ABI/target path equality, version/unknown fields, precedence and explicit roots, no ambient host config).
- [ ] T010 Write plan/report schema and deterministic ordering tests in crates/libferry/tests/contract.rs (after T009, same file). Assert path validation, duplicate/dangling refs, unknown version/field rejection (FR-005/006/017).

### Implementation

- [ ] T011 [P] Define typed diagnostics, stable codes and report severity in crates/libferry/src/error.rs from plan-format contract (FR-017).
- [ ] T012 [P] Implement canonical targets, ABI/slices, target file/path semantics and explicit mapping validation in crates/libferry/src/target.rs (FR-002/014).
- [ ] T013 Define backend-neutral input/graph/member/metadata/action/plan/report model and strict serde JSON serialization in crates/libferry/src/model.rs (T011/012; FR-005/012).
- [ ] T014 Implement strict TOML merge/path resolution and preset loading interface in crates/libferry/src/config.rs; support effective flat default from crates/libferry/data/presets/flat.toml (FR-002/015).
- [ ] T015 [P] Define EditingBackend metadata/capability/edit and SigningBackend inspect/sign/verify interfaces in crates/libferry/src/backend/mod.rs and crates/libferry/src/sign/mod.rs (FR-012/014).
- [ ] T016 [P] Define target resolver dispatch/context interfaces in crates/libferry/src/resolve/mod.rs; centralize source identity/digest and safe relative path validation helpers in crates/libferry/src/model.rs (after T013; FR-003/006).
- [ ] T017 Wire library exports in crates/libferry/src/lib.rs, run contract tests and demonstrate strict schema validation and backend-neutral API shapes (T011–T016).

**Checkpoint**: Foundation green, ready for core vertical slice.

## Phase 3: User Story 1 - Produce and verify a relocatable flat bundle (Priority: P1) 🎯 MVP

**Goal**: Complete flat Linux-arm64 library/CLI plan → apply → standalone check.
**Independent Test**: A→B→C plus system edge fixture, deterministic plan,
relocate output and load at glibc floor inside Docker; check failure cases.

### Tests (red first)

- [ ] T018 [P] [US1] Add small Linux-arm64 fixture recipes in crates/libferry/tests/fixtures/elf/ and red integration tests in crates/libferry/tests/flat_elf.rs for recursive closure, cycles, duplicate/SONAME symlink aliases, explicit root precedence, inherited RPATH vs direct RUNPATH, target tokens, mismatch/missing dependencies, malformed input or output files and empty native bundle (FR-002–007/013).
- [ ] T019 [P] [US1] Add CLI/API parity and deterministic plan/apply/check exit/report tests in crates/libferry-cli/tests/cli.rs for flat flow, source drift, no-overwrite and bad schema (FR-001/005/006/017).
- [ ] T020 [P] [US1] Add Linux real cached package test in crates/libferry/tests/gdal_cache.rs (linux-arm64 v3.13.3.580) and trusted Docker loader harness in ci/gdal/linux.sh; expected closure/relocation and missing dependency/system leak/glibc floor checks (SC-001/006).
- [ ] T021 [US1] Extend crates/libferry/tests/flat_elf.rs with failing isolated apply tests: output path escape/collision, source digest drift, backend writes incorrect metadata, failed final check, source/output unchanged, no partial publication (FR-006/012/013; after T018).

### Implementation

- [ ] T022 [P] [US1] Implement ELF inspection and edit support in crates/libferry/src/backend/lief.rs, normalize DT_NEEDED/SONAME, RPATH/RUNPATH, glibc version needs and retained import metadata; capability and fresh-parse expectations (FR-007/012).
- [ ] T023 [P] [US1] Vendor reviewed auditwheel-derived linux-gnu policy into crates/libferry/data/policies/linux-gnu.toml with hard glibc/loader exclusions, floor 2.35, exact revisions/digests/terms in crates/libferry/data/policies/PROVENANCE.md; implement shared rule precedence and overrides in crates/libferry/src/policy.rs (FR-004).
- [ ] T024 [US1] Implement ELF static resolver in crates/libferry/src/resolve/elf.rs per plan, ordered roots/mappings, compatible arch and loader-context path expansion (T022–T023; FR-003/007).
- [ ] T025 [US1] Implement transitive graph traversal/dedup/cycle and conflict checks in crates/libferry/src/graph.rs with stable search trace and exclusions, context iteration (T024; FR-003/004).
- [ ] T026 [US1] Implement flat member placement, canonical ABI filename/alias map, output collision checks and relative RUNPATH layout in crates/libferry/src/layout.rs (T025; FR-006/007).
- [ ] T027 [US1] Implement deterministic complete ELF plan orchestration in crates/libferry/src/plan.rs with copy/member/edit expected metadata/identity/digests and effective config/policy; read-only except caller writing JSON (T026; FR-005).
- [ ] T028 [US1] Implement independent ELF check in crates/libferry/src/check.rs: output-only closure and identity/path validation, system leaks, glibc floor, malformed/empty native closure, optional plan comparison, typed findings (T027; FR-013).
- [ ] T029 [US1] Implement preflight/temporary sibling staging, planned edit and fresh-parse verification, source identities/invariants and final check then publication in crates/libferry/src/apply.rs (T028; FR-006/012).
- [ ] T030 [US1] Export public plan/apply/check via crates/libferry/src/lib.rs, wire clap argument translation and render JSON/human errors and exit codes in crates/libferry-cli/src/{main,args,render}.rs from API contract (FR-001/017; T029).
- [ ] T031 [US1] Run cargo test for contract/flat_elf/cli/gdal_cache Linux leg and quickstart relocated load in ci/gdal/linux.sh; record actual target/fixture checks, source hash invariance and plan byte equality in docs/usage.md (SC-001/002/006).

**Checkpoint**: MVP independently runnable: review a plan, stage a flat ELF
closure, check after relocation and load trusted fixture. No suffix, PE or
Mach-O feature claims until later phases.

## Phase 4: User Story 2 - Avoid in-process library name collisions (Priority: P2)

**Goal**: Add deterministic suffix/hash/keep rename flow atop completed MVP.
**Independent Test**: Rename B/C but not public A; match disk/identity/imports
and version records; check with no source roots and native load.

### Tests (red first)

- [ ] T032 [P] [US2] Add rename cases in crates/libferry/tests/rename.rs: suffix/hash/no-rename, 16-hex original digest, versioned ELF identity, keep globs, shared alias, conflicting names and edge/version-need consistency; fail before implementation (FR-011, SC-003).
- [ ] T033 [P] [US2] Extend crates/libferry-cli/tests/cli.rs with --rename/--suffix/--keep and invalid flags plus config precedence; add no-rename regression (FR-001/011).

### Implementation

- [ ] T034 [US2] Implement rename decisions, target glob/collision rules, keep seeds/plugins, SHA-256 and fixed suffix preserving ABI extension in crates/libferry/src/rename.rs; validate rename config in crates/libferry/src/config.rs (FR-011).
- [ ] T035 [US2] Integrate final rename map with crates/libferry/src/layout.rs and crates/libferry/src/plan.rs; record every affected edge, SONAME and version-dependency filename update; no changes to original sources (T034; FR-005/007/011).
- [ ] T036 [US2] Validate backend capabilities for ELF version dependency edits; implement/verify ELF reference and version dependency edits in crates/libferry/src/backend/lief.rs; extend crates/libferry/src/check.rs for identity/name mismatch and plan-equivalent metadata; enforce fresh-parse invariants in crates/libferry/src/apply.rs (T035; FR-007/012/013).
- [ ] T037 [US2] Wire suffix/hash/keep overrides in crates/libferry-cli/src/args.rs and run rename/CLI tests plus Docker trusted load with renamed cached Linux fixture using ci/gdal/linux.sh (SC-003; PE/Mach-O rename tests follow US3).

**Checkpoint**: Optional ELF collision isolation works independently; the flat
no-rename flow still passes.

## Phase 5: User Story 3 - Bundle foreign targets from one build host (Priority: P2)

**Goal**: Extend same plan/apply/check/rename to PE and Mach-O, fat support,
portable signing and all supported hosts.
**Independent Test**: From non-native host stage/check PE and Mach-O and verify
on target; validate all five cached RIDs on each host plus universal2 fixtures.

### Tests (red first)

- [ ] T038 [P] [US3] Add PE fixture recipes in crates/libferry/tests/fixtures/pe/ and tests in crates/libferry/tests/pe.rs: case/architecture, API sets/KnownDLL/VC redist, normal and delay imports, export name, fitting vs non-fitting edits, preservation of symbols/checksum, signed untouched/refusal/explicit consent and unsupported cases (FR-009/011/012).
- [ ] T039 [P] [US3] Add Mach-O thin/fat fixture recipes in crates/libferry/tests/fixtures/macho/ and tests in crates/libferry/tests/macho.rs: loader/executable/rpath contexts, required/weak edges, slice selection/conflict, ID/rename and long names/header limits, signature/unsigned negatives, ad-hoc verification (FR-008/010/012/014).
- [ ] T040 [P] [US3] Add target matrix and ambient-host independence tests in crates/libferry/tests/cross_target.rs for all supported targets including fat and wrong arch; assert equivalent target-semantic plans, no host fallback (SC-004).
- [ ] T041 [P] [US3] Extend crates/libferry/tests/gdal_cache.rs to all five RIDs; tests record original digests and transformed file/identity/reference tables, verify explicit redist inputs; native-only tests here, extras/data-mapping tests in US4. Add native ci/gdal/windows.ps1 LoadLibrary and ci/gdal/macos.sh signatures and trusted GDAL loads (SC-003/004).

### Implementation

- [ ] T042 [P] [US3] Vendor reviewed Windows and macOS policy data into crates/libferry/data/policies/{windows,macos}.toml and update PROVENANCE.md in that directory (exact upstream pins/license, target scopes, hard API-set/KnownDLL, UCRT, VC redist, system path rules); integrate policy in crates/libferry/src/policy.rs (FR-004/014).
- [ ] T043 [P] [US3] Extend crates/libferry/src/backend/lief.rs with normalized PE normal/delay imports/export identity, signature/checksum metadata and Mach-O per-slice load/ID/rpath/signature metadata; detect unsupported operations; establish precise LIEF fallback capabilities (FR-008/009/012).
- [ ] T044 [P] [US3] Implement case-insensitive PE resolver in crates/libferry/src/resolve/pe.rs using explicit target system rules, compatible loader/roots/redist context and required imports (depends T042–T043; FR-003/009).
- [ ] T045 [P] [US3] Implement Mach-O resolver in crates/libferry/src/resolve/macho.rs with per-slice loader/entry/rpath context, weak warning and system prefix handling; reject incompatible fat requirements (depends T042–T043; FR-003/008/014).
- [ ] T046 [P] [US3] Implement verified in-place PE import renaming path for fitting names and capability checks in crates/libferry/src/backend/pe_in_place.rs; choose minimal edit or supported fallback; preserve import symbols/unrelated metadata/checksum and enforce signed-input refusal/consent (depends T043; FR-009/012).
- [ ] T047 [US3] Implement LIEF PE fallback and Mach-O slice/edit support in crates/libferry/src/backend/lief.rs, including delayed/import/export metadata gates, no stale invalid cert state when consented, Mach-O install IDs/rpaths and removal of invalidated signature (after T046; FR-008/009/012).
- [ ] T048 [P] [US3] Implement portable apple-codesign sign/verify in crates/libferry/src/sign/apple.rs, verify fat slices and signatures on all hosts (FR-010).
- [ ] T049 [P] [US3] Implement opt-in system codesign signer in crates/libferry/src/sign/codesign.rs; keep default verification portable (FR-010).
- [ ] T050 [US3] Integrate target dispatch, VC/signed keep, per-context graph and per-slice identity/lookup choices in crates/libferry/src/{graph,layout,rename,plan}.rs; record backend choice, edit/slice/sign actions and consent, fail unsupported plans (T044–T049; FR-005/008–011/014).
- [ ] T051 [US3] Extend crates/libferry/src/{check,apply}.rs and sign/mod.rs to execute/verify all planned edits and signatures; check output-only closure all formats, PE names and architecture, Mach-O per-slice signatures, nonrelocatable paths; fail with typed findings (FR-006/012/013/014).
- [ ] T052 [US3] Extend public/CLI wiring in crates/libferry/src/lib.rs and crates/libferry-cli/src/args.rs for target/signing consent/redist flags and cross-host fixtures; no CLI-specific engine logic (FR-001/014).
- [ ] T053 [US3] Add native CI jobs in .github/workflows/ci.yml: Linux x64/arm64, macOS x64/arm64, Windows x64, verified LIEF cache, locked fmt/lint/build/test, all-target structural on every host and corresponding native trusted load/signature checks; no silent skipped fixture legs (SC-003/004/006).
- [ ] T054 [US3] Run and record native PE fitting/fallback load, Mach-O thin/fat verification and Linux x64/arm64 Docker loads plus cached matrix evidence in docs/limitations.md; resolve failures before checkpoint; PE delay/export/signed semantics and signature corruption must be exercised (SC-003/004/006).

**Checkpoint**: All-format flat core and rename work from each supported host;
native target tests pass. No archive/layout assumptions.

## Phase 6: User Story 4 - Stage package and app directory layouts (Priority: P3)

**Goal**: Four data presets, custom layout/policy and extra mappings for both
audiences. **Independent Test**: stage each built-in and custom configuration
with native deps + plugin + data, relocate, check and load matching fixture.

### Tests (red first)

- [ ] T055 [P] [US4] Add crates/libferry/tests/presets.rs fixtures for NuGet/JNI/.app/AppDir/custom, supported target matrix, default rename rules, relative per-file paths, explicit plugin recursion/data digest, hard/soft policy overrides, existing output and unsafe relative paths; check moved dirs (FR-015/016; SC-005).
- [ ] T056 [P] [US4] Extend crates/libferry-cli/tests/cli.rs for --preset NAME_OR_PATH, --config, extras, incompatible layouts/target and independent check with effective config (FR-001/015/016).

### Implementation

- [ ] T057 [P] [US4] Author data presets crates/libferry/data/presets/{nuget,jni,macos-app,appdir}.toml from config contract, with all role directories, allowed targets, policy/default rename and lookup/ID choices (FR-015).
- [ ] T058 [P] [US4] Vendor reviewed AppImage excludelist overlay in crates/libferry/data/policies/appimage-overlay.toml and record upstream revision/digests/license in PROVENANCE.md; layer soft policy in crates/libferry/src/policy.rs (FR-004/015).
- [ ] T059 [US4] Complete custom preset/config path loading, template tokens, validation, extras schema and include/exclude layering in crates/libferry/src/config.rs (T057–T058; FR-015/016).
- [ ] T060 [US4] Extend crates/libferry/src/{layout,graph,plan}.rs for general data layout, plugin seeds, non-binary extras and relative target lookup paths/identity policy; enforce PE flattening and collision/path rules (T059; FR-015/016).
- [ ] T061 [US4] Complete extras copy/digest and layout-aware standalone/plan-aware verification in crates/libferry/src/{apply,check}.rs, including policy consistency, no source fallback; wire preset/config in crates/libferry-cli/src/args.rs (FR-013/015/016).
- [ ] T062 [US4] Run crates/libferry/tests/presets.rs and CLI tests, relocate all built-in/custom fixtures and trusted native loads appropriate to host; document examples in docs/usage.md, including external archive creation responsibility (SC-005).

**Checkpoint**: Four preset data files and user-created data preset proven
through identical engine; explicit plugin/data closure and output verification.

## Phase 7: Polish & Cross-Cutting Concerns — v1 release gates

**Purpose**: Real build-output parity, reproducibility, full CI evidence,
docs/licenses/distribution. Never claim release-ready without SC-007.

- [ ] T063 Obtain/pin matching gdal.netcore build outputs, legacy manifests and upstream commit/test scripts for five RIDs in ci/fixtures.toml; if missing, report release gate blocked (cached package tests are not substitute).
- [ ] T064 Write real parity regression harness in crates/libferry/tests/gdal_build_parity.rs and target configs in crates/libferry/tests/fixtures/gdal/ for ordered vcpkg/GDAL/PROJ/redist roots, -maxrev, platform keep exceptions, 2.35 floor and explicit extras; compare file lists/imports/needed/version/identity tables against legacy (SC-007).
- [ ] T065 Run five-RID parity using ci/gdal/{linux.sh,macos.sh,windows.ps1}; run existing gdal.netcore load/smoke tests including uniquely named libs, GDAL/PROJ version and CLI smoke. Record reviewed explanations for every difference and evidence in docs/limitations.md; fix incompatibilities rather than relax gates (SC-007).
- [ ] T066 [P] Complete README.md and docs/{usage,policy-maintenance,limitations}.md for library API, CLI, target rules/preset/config examples, unsupported features, verified hosts, policy update process and fixture reproduction (FR-001/014/015/017).
- [ ] T067 [P] Audit both license texts and all linked/vendor data notices in THIRD-PARTY-NOTICES.md and crates/libferry/data/policies/PROVENANCE.md against exact dependency inputs; ensure crate and artifact packages include them (FR-018, SC-008).
- [ ] T068 Implement release preparation and reproducible build/test/checksums/runtime dependency audit in ci/release.py and .github/workflows/release.yml, five host binaries + library/CLI Cargo packaging + Homebrew formula generation, verified cached/vendor LIEF and pinned dependencies, publication gated on CI + parity + explicit maintainer approval (FR-018).
- [ ] T069 Run full locked fmt/clippy/test/build and ci/release.py packaging dry run; confirm complete CI matrix (no skipped legs), validation using specs/001-libferry-v1/quickstart.md, no external LIEF needed, checksum/license completeness, timings/peak memory for GDAL closure documented. Record evidence in docs/limitations.md (SC-001–008).

**Release checkpoint**: Every acceptance gate passes, no unexplained real-output
differences, artifacts reviewed/licensed. Publication separate and authorized.

## Dependencies & Execution Order

- Phase 1 → Phase 2 → Phase 3 (US1 MVP) → Phase 4 (US2 ELF rename) →
  Phase 5 (US3 all-format rename/sign) → Phase 6 (US4 data layouts) →
  Phase 7 (full acceptance/release). US2 and US3 both P2; US2 establishes a
  common rename map before extending formats. US4 uses all three formats.
- Tests for each phase first; prove failing assertions before implementation
  (compilation stubs permitted to establish test harness). Tests may be
  expanded as earlier stories expose API, but cannot be deferred past story.
- Each story independently validated at checkpoint with prior shared workflow,
  no need for later stories. Do not claim all-format rename at US2.
- Setup parallel wave after T001 for T002–T005; T006/T007 after relevant setup,
  T008 after all. T009/T010 same test file: sequential. Foundation T011/T012
  then T013; T014–T016 after model; T017 integrates.
- US1 test wave T018–T020 then T021; T022/T023 independent; T024–T031 ordered.
- US2 test wave T032/T033; T034–T037 ordered.
- US3 test wave T038–T041. T042/T043 may run independently; T044–T046 after
  them, T047 after T046. T048/T049 can run independently after interfaces;
  T050–T054 integrate/validate.
- US4 test wave T055/T056, then independent T057/T058, T059–T062 ordered.
- Phase 7 parity T063→T064→T065. T066/T067 independent after parity evidence,
  T068 after notices. T069 last. Avoid simultaneous edits to common modules.
- [P] means parallel only in explicitly identified wave, never across a
  prerequisite edge. Cross-phase test scaffolding can be prepared earlier,
  but implement in dependency order.

## Parallel examples by story

| Story | Parallel wave (separate files) | Integration gate |
|---|---|---|
| US1 | T018 ELF fixtures/tests, T019 CLI tests, T020 GDAL fixture harness | T021 then resolver/plan/apply/check |
| US2 | T032 rename tests, T033 CLI tests | T034 rename map |
| US3 | T038 PE fixtures, T039 Mach-O fixtures, T040 matrix, T041 GDAL/native harness | T042/T043 then independent format resolvers and signers |
| US4 | T055 preset fixtures, T056 CLI tests; T057 preset data, T058 policy overlay | T059 config and layout |

## Requirement and success traceability

| Requirement | Implementation tasks | Test / verification tasks |
|---|---|---|
| FR-001 | T030 T052 T061 | T019 T033 T056 T069 |
| FR-002 | T012 T014 T024 | T009 T018 T040 |
| FR-003 | T024 T025 T044 T045 T050 | T018 T038 T039 T040 |
| FR-004 | T023 T042 T058 | T018 T038 T055 |
| FR-005 | T013 T027 T035 T050 | T010 T019 T031 T040 |
| FR-006 | T029 T051 T060 | T019 T021 T055 |
| FR-007 | T022 T024 T026 T036 | T018 T020 T032 T031 |
| FR-008 | T043 T045 T047 T050 | T039 T054 |
| FR-009 | T044 T046 T047 | T038 T054 |
| FR-010 | T048 T049 T051 | T039 T054 |
| FR-011 | T034 T035 T036 T050 | T032 T038 T039 |
| FR-012 | T029 T036 T047 T051 | T021 T038 T039 |
| FR-013 | T028 T036 T051 T061 | T020 T038 T039 T055 |
| FR-014 | T044 T045 T048 T050 T053 | T040 T041 T054 |
| FR-015 | T057 T059 T060 | T055 T056 T062 |
| FR-016 | T059 T060 T061 | T055 T062 |
| FR-017 | T011 T030 T052 | T019 T056 |
| FR-018 | T005 T006 T067 T068 | T069 |
| SC-001/002 | T027 T029 T030 | T031 |
| SC-003 | T034 T036 T046 T047 | T037 T054 |
| SC-004 | T050 T053 | T040 T041 T054 |
| SC-005 | T057–T061 | T055 T062 |
| SC-006 | T028 T051 | T020 T054 |
| SC-007 | T063 T064 | T065 |
| SC-008 | T067 T068 | T069 |

## Implementation Strategy

Deliver US1 after setup/foundation, verify its independent MVP, then US2
and US3 before US4. Preserve tests for earlier stories. Parallelize only
within documented independent waves; keep integration ownership single.
All four stories and Phase 7 are required for release. Record failing checks,
do not substitute cached older package parity or foreign static analysis for
native/load acceptance. Commit logical tasks locally; review before push.

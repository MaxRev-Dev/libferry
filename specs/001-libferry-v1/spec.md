# Feature Specification: libferry v1 — Native Dependency Bundling

**Feature Branch**: `001-libferry-v1`

**Created**: 2026-12-11

**Status**: Draft

**Input**: [Maintainer design seed](../../docs/design-seed.md) and [research](../../docs/research/).

Both binding packagers (NuGet, JNI, npm, Go, Rust) and application bundlers
need a relocatable native library/executable closure without maintaining separate
OS scripts. libferry's first consumer is gdal.netcore. v1 delivers a library
and CLI for staging plain directories, not ecosystem-specific archive creation.
The same workflows must work on Linux, macOS and Windows.

## Clarifications

### Session 2026-12-11

- Q: Which target identifiers and architecture coverage? → A: (proposed, pending maintainer review) Use .NET-style canonical RIDs `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`, `win-x64` (the five acceptance targets), plus `osx-universal2` for explicit x64+arm64 Mach-O; Linux means glibc ABI, not musl. Thin target requests may select only the matching fat slice; universal requests require both, never synthesize missing slices.
- Q: How are config, overrides and plan versions represented? → A: (proposed, pending maintainer review) Strict TOML schema v1 for both built-ins and custom presets/config; merge base defaults → named preset → user config → explicit CLI overrides (scalar/list replacement, no implicit environment); JSON plan has independent integer `schema_version: 1`, complete effective settings, source digests and relative destinations. Reject unknown schema/fields; require new plan for changed inputs or incompatible schema.
- Q: What are rename defaults and naming conventions? → A: (proposed, pending maintainer review) Flat and NuGet default to none (public binding names are sensitive); JNI/Maven defaults to original-content SHA-256 first 16 lowercase hex characters as suffix; macOS .app and AppDir default to none; always keep entry seeds and explicit plugin names by default, plus user keep patterns, VC runtime and unchanged signed PE. Provide configurable fixed suffix (e.g. `-maxrev`) and preserve ABI version/extension; hash conflicts fail rather than shorten or overwrite.
- Q: Which system-library policies and provenance? → A: (proposed, pending maintainer review) Vendor reviewed architecture-aware snapshots derived from auditwheel 6.8.2 manylinux_2_35 policy for glibc/standard runtime exclusions and version data (default glibc 2.35, configurable), delvewheel 1.13.4 target-system lists plus explicit API-set/KnownDLL and UCRT rules (Windows 10+ baseline; VC redist from explicit roots, not system), and delocate-style /usr/lib and /System/Library rules for macOS; AppDir uses a reviewed AppImage excludelist overlay. Pin exact upstream revisions/content hashes and licenses/notices before shipping, never fetch policies at runtime. User include overrides may override soft exclusions but never hard glibc/loader or API-set/KnownDLL exclusion rules.
- Q: What are the layout and failure boundaries? → A: (proposed, pending maintainer review) Stage new output directories only; no archive creation/merging, symlink outputs or automatic dlopen detection. Use real dereferenced files, explicit weak Mach-O missing-edge warnings (all delay/normal imports required), fail on unsupported runtime lookup mechanisms or conflicting destinations; do not mutate signed PE unless explicit signature-loss consent recorded in plan (no re-signing). Preserve public names via keep rules, not arbitrary string rewriting; publish only after successful re-parse/sign/check.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Produce and verify a relocatable flat bundle (Priority: P1)

As either kind of packager, I want to describe a seed binary, dependency search
roots and target, review the transitive dependency plan, then apply it to a
flat folder and check the result without changing my build tree.

**Why this priority**: This is the smallest complete value-producing workflow
on one target; it replaces hand-maintained copy/relink scripts.

**Independent Test**: On linux-arm64, stage a fixture executable/library A
depending on B depending on C plus a system dependency, with build-only search
paths. Inspect the plan, apply it, move the output to a new directory, check it
and load a trusted fixture in a clean target environment with no build search paths.

**Acceptance Scenarios**:

1. **Given** explicit target roots containing A, B and C, **When** planning,
   **Then** the plan includes A/B/C exactly once, records excluded system edges
   and their reason, assigns destinations and describes all required edits without
   writing source or output files.
2. **Given** the same inputs/config twice, **When** planning, **Then** the
   plans are byte-identical; applying a saved plan verifies the input identities
   and creates a runnable output with only relative bundled lookup paths.
3. **Given** a relocated valid output folder, **When** checking without a plan,
   **Then** the report confirms closure and policy compliance; deleting C, leaking
   a system library or exceeding the selected glibc floor yields a non-success
   report identifying the binary and dependency.
4. **Given** a changed source, conflict, malformed binary or unresolved required
   import, **When** planning/applying/checking, **Then** the operation fails with
   an actionable diagnostic rather than guessing or changing sources.

---

### User Story 2 - Avoid in-process library name collisions (Priority: P2)

As a binding packager or app distributor, I want optionally unique bundled
library names while preserving public ABI names and intentionally shared runtimes.

**Why this priority**: Relocation alone does not avoid collisions with libraries
already loaded by the host application.

**Independent Test**: On the US1 fixture, run suffix, content-hash and no-rename
cases; keep A's name, rename B and C, compare every reference/identity, and load
the staged output. Repeat for all three formats as US3 comes online.

**Acceptance Scenarios**:

1. **Given** a suffix or hash rename mode plus keep patterns, **When** planning,
   **Then** only eligible bundled libraries get new names, every affected
   reference and self-identity is recorded and name conflicts are detected
   before writing.
2. **Given** that plan, **When** applying and checking, **Then** the disk names,
   dependency names and library identities agree, including ELF versioned names,
   Mach-O install IDs, and PE normal/delay imports and export DLL names where present.
3. **Given** an edited signed PE, **When** apply is attempted without explicit
   signature-loss consent, **Then** it refuses; unchanged signed inputs may be
   copied without damaging their signatures.

---

### User Story 3 - Bundle foreign targets from one build host (Priority: P2)

As a cross-platform packager, I want to produce PE, ELF and Mach-O bundles on
Linux, macOS or Windows using supplied target roots, rather than each target's
loader or platform-specific inspection utilities.

**Why this priority**: A shared build pipeline across OSes is libferry's key
differentiator.

**Independent Test**: From a Linux host, prepare a PE DLL closure and a Mach-O
closure (including fat x64/arm64 inputs), check both; transfer outputs to Windows
and macOS for native load/signature checks. Repeat static preparation on macOS
and Windows hosts with all target formats.

**Acceptance Scenarios**:

1. **Given** foreign-target libraries and explicit roots, **When** plan, apply and
   check run on any supported host, **Then** no host loader or target execution
   is required, and equivalent target-relative output names, imports and policy
   decisions result.
2. **Given** a required Mach-O slice or an architecture mismatch, **When**
   resolving, **Then** the planner selects compatible dependencies for the
   requested slice set, preserves and verifies every shipped slice, or fails
   if the requested slice set cannot be supplied.
3. **Given** edited or unsigned Mach-O files, **When** applying, **Then** they
   are ad-hoc signed and their signatures checked; check detects unsigned or
   invalid signatures even on a non-macOS host.
4. **Given** Windows DLLs, **When** applying and checking, **Then** the DLLs
   share the loading directory, imports resolve to matching bundled names
   or permitted target-system names, and trusted Windows load tests succeed.

---

### User Story 4 - Stage package and app directory layouts (Priority: P3)

As a binding packager or app bundler, I want reusable presets and explicit
extra files so I can stage an ecosystem-ready directory without modifying
the dependency engine for each layout.

**Why this priority**: The core workflow must work before layout convenience
can be validated; both audiences are in scope for v1.

**Independent Test**: Use each built-in preset to stage small trusted target
fixtures and data, move the resulting directory, check its expected locations
and library closure. Use a custom config with a fifth directory arrangement
through the same mechanism.

**Acceptance Scenarios**:

1. **Given** a NuGet or JNI/Maven preset and selected target, **When** applying,
   **Then** binaries land in the configured target-specific native directory,
   ready for packaging by the consumer, with required relative references.
2. **Given** macOS app or Linux AppDir/AppImage staging preset, **When** applying,
   **Then** executables, native dependencies and declared extras are arranged
   in the chosen bundle's expected directories with relocatable lookup paths.
3. **Given** explicit native plugins and non-binary files (e.g. proj.db),
   **When** planning, **Then** plugins are additional dependency seeds and
   data files are copied unchanged to their specified relative locations.
4. **Given** a custom preset/config or user policy overrides, **When** running
   plan and check, **Then** those validated settings control both operations
   without changing code; unsupported combinations or out-of-root paths fail.

### Edge Cases

- Dependency graphs may contain cycles, shared transitive dependencies, multiple
  seeds, symlink aliases and versioned names; terminate and deduplicate by resolved
  library identity, not simply by filename. Distinct conflicting libraries with
  the same final destination fail; no silent overwrites.
- Build paths can contain spaces/non-ASCII text or paths written in target OS
  syntax; only explicit source roots/mappings and the chosen target's filename
  and path rules determine resolution. Windows filename comparison is case insensitive.
- Absent required dependencies, delayed imports, optional weak Mach-O references,
  wrong-architecture candidates, malformed/truncated binaries and unsupported
  loader features must be distinguished explicitly; required unresolved edges fail.
  Normal and delay imports are required; unresolved weak Mach-O edges are
  explicit warnings, never silently classified as system.
- Mach-O header capacity may prevent requested edits; do not publish a partially
  edited or invalidly signed bundle. Refuse unsupported signed PE edits unless
  explicit consent is recorded.
- Linux RUNPATH is not inherited by indirect dependencies. All copied native
  libraries must carry appropriate origin-relative lookup paths, independent of
  the build directory. No glibc/loader-family library may be bundled.
- Reject unsafe relative destinations, source/destination overlap and
  input mutations between plan and apply. Failure must not corrupt existing bundles.
- Renaming does not discover dynamically constructed library names or change
  managed/native source code. Keep externally loaded names by configuration.
- Native loader and signature tests are run on trusted fixtures only; users can
  inspect foreign or untrusted inputs without running them.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Expose planning, applying and checking through a library API and
  equivalent thin CLI, with structured success and diagnostics, for both audiences.
- **FR-002**: Accept explicit target, one or more seed libraries/executables,
  ordered target search roots, target path mappings, output location and config;
  reject incompatible formats, architectures and unsupported target ABI.
  Canonical v1 targets are the five acceptance RIDs and osx-universal2;
  thin Mach-O target requests select the matching slice, universal2 requires
  both x64 and arm64. Native host release platforms are Linux x64/arm64,
  macOS x64/arm64 and Windows x64. Reject unsupported target names.
- **FR-003**: Discover the complete required dependency closure by statically
  emulating target loader search rules, including transitive dependencies,
  cycles, aliases, and versioned names. Never execute target binaries, a loader,
  or external inspection commands in plan/apply/check.
- **FR-004**: Classify system vs bundled dependencies with versioned target policy
  data and user overrides; never bundle the ELF glibc/loader family. Record
  inclusion/exclusion rationale and ordered search evidence. Hard excludes
  (glibc/loader family, target Windows API sets and KnownDLLs) cannot be overridden;
  VC runtime dependencies are taken from explicit redist roots, not system classification;
  UCRT is a target-platform dependency (Windows 10+ baseline).
  Default Linux glibc floor is 2.35; AppDir adds a reviewed AppImage policy overlay.
- **FR-005**: Emit a deterministic, versioned JSON plan listing graph edges,
  excluded dependencies, source paths and content identities, destinations,
  renames, every edit, signing and effective policy; perform no source or
  destination mutations during plan. Same inputs produce identical plan bytes.
  Plan schema version 1 is independent of product version; unknown fields and
  incompatible schema versions fail, not silently downgrade.
- **FR-006**: Apply saved plan decisions without re-resolving sources or policy;
  preflight unsupported plan versions, unsafe paths, conflicts and changed inputs.
  Copy/edit staged files only, preserve input bytes, and leave no published
  partial bundle on failure. v1 applies only into a new, absent output root;
  it does not merge into or overwrite existing folders. Dereference input
  symlink aliases to regular files; no output symlinks.
- **FR-007**: Rewrite ELF dependency names and SONAMEs when applicable, remove
  build search paths and use per-binary relative DT_RUNPATH based on `$ORIGIN`,
  covering both flat and preset layouts. Check required symbol versions against
  the configured glibc floor.
- **FR-008**: Rewrite Mach-O bundled load paths and install IDs, remove obsolete
  LC_RPATH entries, use only layout-relative `@loader_path`/`@rpath` lookup for
  bundled dependencies, and handle all shipped fat slices.
- **FR-009**: Stage Windows EXEs/DLLs requiring one shared closure in a flat
  loading directory; update normal and delay-import names and DLL export
  identity where renamed. Preserve imported symbols and valid unchanged
  signatures; reject signed edits by default, with explicit consent required
  to drop the signature.
- **FR-010**: Ad-hoc sign unsigned or modified Mach-O outputs from any supported
  host and validate signatures after signing; retain valid unchanged signatures.
- **FR-011**: Offer no rename, fixed suffix, and deterministic original-content
  hash rename modes with per-library keep exceptions; preserve public seed
  and explicitly supplied plugin names by default; keep VC runtime and unchanged
  signed PE names. Fixed suffix or a hyphen followed by the first 16 lowercase
  hex characters of original SHA-256 precedes the format's ABI version/extension.
  Update all affected edges and identities; reject ambiguous/colliding output names.
- **FR-012**: Re-parse every binary write to verify planned edits and preserved
  dependency/symbol/slice invariants and report mismatch or parse error as failure.
- **FR-013**: Check a standalone output directory with target/preset/config,
  optionally against its plan, reporting unresolved deps, leaked system libs,
  glibc floor violations, unsigned/invalid Mach-O, import/self-identity mismatch
  non-relocatable bundled paths, malformed native members and an empty native
  closure. Without a plan, check verifies present binaries, not omitted unrelated
  files; with a plan, verify the expected member list and data digests. Exit
  nonzero for violations.
- **FR-014**: Plan, apply and check ELF, PE and Mach-O targets on each supported
  host OS using only explicit target data, including fat Mach-O and architecture
  compatibility, not host environment discovery.
- **FR-015**: Ship NuGet runtimes, JNI/Maven jar, macOS .app and Linux
  AppDir/AppImage staging presets as data; each defines supported targets,
  destination templates, relative search-path policy, rename behavior and
  system-lib policy. Support user-authored data presets with the same interface.
  Presets/config use strict TOML schema v1 and precedence base → preset → user
  config → explicit CLI flags (replace scalar/list values). Flat, NuGet, .app
  and AppDir default to no rename; JNI/Maven defaults to hash. Layouts:
  flat at root; NuGet runtimes/<rid>/native; JNI/Maven natives/<rid> (customizable
  resource path); .app Contents/MacOS + Contents/Frameworks + Contents/PlugIns
  + Contents/Resources;
  AppDir usr/bin + usr/lib + usr/share. Each native plugin is a seed.
  NuGet/JNI accept the five standard RIDs; macOS .app and flat can also
  stage universal2; AppDir is ELF-only.
- **FR-016**: Include explicit extra file mappings and native plugin seeds;
  copy non-binary data byte-for-byte, scan native extras recursively and place
  files only within output root; detect extra file conflicts before writing.
- **FR-017**: Provide clear machine-readable and human-readable diagnostics
  identifying failing target, binary, missing/conflicting edge or edit,
  attempted resolutions and corrective context.
- **FR-018**: Distribute dual MIT OR Apache-2.0 licensed library and standalone
  CLI artifacts for supported host platforms, with third-party notices,
  including the linked binary engine and vendored policies, and documented
  host runtime prerequisites.

### Key Entities *(include if feature involves data)*

- **Target**: OS, architecture or explicit fat slice set, ABI, target path semantics.
- **Seed/extra file**: User-provided source and role; optional destination mapping.
- **Policy/preset**: Versioned target exclusion rules, layout, rename defaults,
  user overrides, glibc floor, upstream provenance.
- **Binary and dependency edge**: Source path/content identity, format, slice(s),
  library self-identity, raw import, importing binary, resolved library or
  exclusion reason, required/optional kind and resolution trace.
- **Plan**: Versioned immutable record of effective settings, inputs, graph,
  destinations, copy, edit and sign actions.
- **Check report**: Finding collection with stable diagnostic codes and
  pass/fail status, bound to target and policy; optionally compares plan.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: US1 yields 100% of expected non-system libraries and zero
  excluded libraries for a transitive fixture; moving the output and removing
  build search paths does not prevent loading it on the target.
- **SC-002**: Repeated plans on identical inputs are byte-identical; all
  intentional source drift, collision and unsafe-path tests fail before output
  publication and leave source hashes unchanged.
- **SC-003**: For suffix/hash/keep fixtures on all formats, 100% of planned
  filenames, references and self-identities match fresh inspection; native
  load tests pass and signed-edited PE is refused without consent.
- **SC-004**: The host/target matrix stages and checks the five gdal.netcore
  RIDs on each supported host OS; all selected Mach-O slices and signatures
  pass validation, and no target execution or host loader is needed for bundling.
- **SC-005**: Each of four built-in presets and one custom preset passes its
  layout and relocation fixture; all declared extras are present at requested
  destinations with exact non-binary content.
- **SC-006**: Check rejects all seeded unresolved import, system leak, glibc
  floor, invalid/unsigned Mach-O, and mismatched filename/identity cases
  with a specific diagnostic and non-success result, independently of apply.
- **SC-007**: Before v1 release, on vcpkg/build output for all five gdal.netcore
  RIDs, reproduce packaged native file lists and import/needed tables with
  zero unexplained differences; existing gdal.netcore load/smoke tests pass on
  Linux, macOS and Windows targets. Cached packaged binaries are a real-binary
  regression baseline, not a substitute for this build-output parity gate.
- **SC-008**: Release artifacts for each supported host include both project
  license texts, applicable third-party notices and documented runtime requirements.

## Assumptions

- The supported scope is native libraries and executable seeds in plain folders;
  ecosystem packaging (nupkg/jar/AppImage container creation), package-manager
  build orchestration, automatic discovery of arbitrary dlopen plugins,
  Developer-ID signing/notarization and Authenticode re-signing are out of scope.
- For inputs using runtime-specific search mechanisms not represented in config,
  fail with a diagnostic rather than claiming complete OS loader emulation.
- Consumers supply native build outputs, target roots, and paths of extras;
  installers/runtime launchers and application-specific data registration remain
  consumer responsibilities.
- The test baseline is gdal.netcore's linux-x64/arm64, osx-x64/arm64 and win-x64
  outputs, including its explicit runtime/keep-policy choices; the bundled
  examples must not hardcode GDAL-specific behavior into the product.

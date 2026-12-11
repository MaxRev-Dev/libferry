<!--
Sync Impact Report
Version: 1.0.0 → 2.0.0 (maintainer-approved pre-implementation YAGNI amendment;
incompatible relaxation of build/release requirements).
Principles V, VI: only target-selected thin output from fat Mach-O input;
apple-codesign is the sole v1 signing backend.
Principle VII: focused test-first coverage, optional cached GDAL fixtures with
explicit skip, native CI and a simple manual GDAL comparison.
Principle VIII: normal lief-build download + CI cache, release checksums;
no prebuilt pin manifest/reproducible-build mandate.
Engineering Constraints: prefer smallest design satisfying the v1 stories.
Templates: plan/tasks updated for simplified releases; spec remains compatible.
Feature artifacts: all synchronized in specs/001-libferry-v1/.
Migration: no implementation or published v1 contract exists yet.
Deferred placeholders: none.
-->
# libferry Constitution

## Core Principles

### I. Library First, Thin CLI

All dependency discovery, planning, editing, signing and verification MUST be usable
through a documented Rust library API, with no CLI process or implicit process-global
configuration required. The CLI MUST only translate arguments/configuration into API
calls and render results and diagnostics. Expose typed errors and structured reports
to library consumers. This lets binding packagers and application bundlers integrate
the same engine without reimplementing it.

### II. Static Inspection, Target Loader Semantics

Discovery and verification MUST parse binary metadata without executing target binaries,
the host loader, or external dependency-inspection tools (including ldd, otool and
dumpbin). Emulate the selected target's loader rules using explicit search roots and
target data, never ambient host library directories or search environment variables.
Unsupported or ambiguous resolution MUST be reported rather than guessed. Native
load/smoke tests of trusted fixtures are a separate test activity, not discovery or
verification logic.

### III. Deterministic Plan → Apply → Check

Plan MUST be read-only with respect to sources and destination and produce a
versioned JSON document recording resolved and excluded libraries, source identities,
destinations, edits, policy and signing decisions. Identical inputs, roots and config
MUST yield identical plans. Apply MUST execute only the recorded decisions, reject
unsupported plan versions and changed inputs, and never silently re-resolve them.
Check MUST also work independently on existing bundles. Errors MUST be actionable
and failed operations MUST NOT report success or modify source libraries.

### IV. Policy and Presets Are Data

System-library exclusions, inclusion overrides, rename exceptions and packaging
layouts MUST be represented in shipped versioned data files, not per-ecosystem
code branches. Built-in and custom presets MUST use the same validated config
mechanism. Resolve and check MUST consume the same effective policy; upstream
policy data MUST have pinned provenance and compatible redistribution notices.

### V. Any-Host, Explicit Target

All supported ELF, PE and Mach-O operations MUST work independently of the host OS
given the target libraries, including ad-hoc Mach-O signing and selection of the
requested architecture from a fat Mach-O input (thin output).
A target's OS, architecture and ABI MUST be explicit and validated; never silently
select host architecture or mix incompatible inputs. Keep binary editing and signing
behind independent backend interfaces. apple-codesign is the only v1 signer;
no native signing utility is required.

### VI. Verify Every Edit

Every binary write MUST be followed by a fresh parse of the output and comparison
against the planned changes and retained import/architecture invariants; a backend write
returning without an error is not evidence of success. Re-sign altered Mach-O and
verify signatures after the final edit. Reject unsupported edits (including signed
PE edits without explicit consent) with diagnostics. Final check MUST validate
the on-disk closure against target loader rules and effective policy.

### VII. Tests Against Real Binaries

Each story MUST have focused failing tests before implementation, using small,
trusted fixtures and representative failures. Real gdal.netcore 3.13.3.580 cached
packages are the integration baseline; skip these optional tests with a clear
message when packages are absent. Native CI MUST exercise Linux, macOS and Windows
loads on the target architecture; Linux load tests may also run locally in Docker.
Provide a simple folder/metadata comparison script and instructions for the
maintainer to check real GDAL output parity and run existing smoke tests on the five
RIDs. Explain differences; no automated upstream build/fixture pinning pipeline.
Structural inspection alone cannot prove runtime compatibility.

### VIII. Redistributable Open Source

libferry MUST be dual licensed MIT OR Apache-2.0. Distributions MUST carry both
license texts and all required third-party licenses/notices, including statically
linked LIEF and vendored policy data. Use a locked Cargo workspace, lief-build's
normal prebuilt download with CI caching, and release CLI artifacts with checksums for the five supported hosts.

## Engineering Constraints

Rust library and separate CLI crates form one workspace. Use LIEF Rust 1.x behind
an editing-backend trait, with a minimal PE name-editing path and an explicit
fallback, and apple-codesign behind a signing-backend trait. Prefer the smallest
design that satisfies the four v1 stories; add no speculative
abstractions, options or extension points. Use data and format-specific logic
rather than duplicate packager implementations. Input bundles are
not trusted as code. Constrain all outputs to the requested output root and handle
collisions, incompatible architecture and unrepresentable edits explicitly.
Distribution is a CLI executable with statically linked LIEF; do not claim
fully static runtime linkage.

## Development and Release Gates

Plans MUST map requirements to these principles and identify real-fixture, native
load, cross-host, and failure-path tests. Tasks MUST make tests and source
verification explicit and keep independent story checkpoints. Review the
spec/plan/tasks for consistency before coding; require fmt, lint, unit, integration
and applicable native-load CI checks before release. Document tested hosts/targets,
limitations, and policy provenance. No implementation or release exception may
weaken a MUST requirement without an approved amendment.

## Governance

This constitution governs specs, plans, tasks, implementation and release reviews.
The maintainer ratifies amendments with rationale, impact on dependent artifacts,
and a migration path for affected contracts. Increment MAJOR for incompatible
principle removals/redefinitions, MINOR for added/materially expanded principles,
and PATCH for non-semantic corrections. Record the amendment date and synchronize
templates and affected specifications. Review constitution compliance at planning,
implementation review and before release; unresolved violations block approval.
Explicitly document compatible alternatives and their validation evidence.

**Version**: 2.0.0 | **Ratified**: 2026-12-11 | **Last Amended**: 2026-12-11

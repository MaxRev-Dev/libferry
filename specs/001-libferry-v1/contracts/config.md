# Config and preset contract (TOML schema v1)

Config is local, strict and human-editable. All fields and enumerations below
are validated; no implicit host environment settings. A custom preset uses the
same fields as a built-in; select either built-in name or explicit preset path.
Merge base defaults → preset → user config → explicitly supplied CLI overrides.
Scalars and lists replace; nested tables merge fieldwise. Unknown keys/versions
fail. Resolve relative host paths against declaring config file (CLI paths
against invocation cwd); target paths follow target syntax, not host syntax.

| Key | Value / meaning |
|---|---|
| schema_version | integer 1, required in each config/preset |
| target | canonical RID (required in effective input), supported_targets in preset |
| output | new absent host directory path |
| seeds | array of {path, role=library/executable/plugin, optional destination}; required for plan |
| search_roots, redist_roots | ordered arrays of existing host dirs (not recursive); target data only |
| path_mappings | array of {target_prefix, host_root}; longest matching target prefix; reject equal conflicting prefixes and escapes |
| executable_context | optional explicit host source path to entry executable for target path context; if not available and needed fail |
| policy | table with selected policy IDs, include/exclude globs and optional glibc_floor e.g. "2.35" |
| rename | table: mode=none/suffix/hash, suffix when mode=suffix, keep glob list (logical basenames) |
| layout | table: library_dir, executable_dir, plugin_dir, data_dir; optional lookup strategy=relative_loader/rpath, install_id=loader_relative/rpath; supported template {rid} only |
| signing | table: mach_o_backend=apple (default) or codesign (macOS opt-in); allow_pe_signature_loss=false by default |
| extras | array of {path, kind=data/plugin, destination}; destination relative to output; plugin is also seed |

All pattern matching uses basename glob semantics (*, ?, character classes),
case-insensitive on PE, case-sensitive otherwise, with explicit match errors.
A suffix must be nonempty filesystem-safe and begin with a hyphen; insert it
before ABI-version/extension (.so.N, .N.dylib, .dll). Hash uses "-" + first
16 lower-case hex characters of SHA-256 of **original** bytes. Entry seeds,
explicit plugins, VC runtime and signed PE are keep-name by default; user keep
rules add to that set. Signed edits due to changed imports still require consent.
Name conflicts fail even in hash mode. Public ABI names never inferred from
arbitrary string constants; consumer can keep more names.

## Shipped preset data

| Name | Targets | Native library / executable / plugin dirs | Data dir | Rename |
|---|---|---|---|---|
| flat | all six | . / . / . | . | none |
| nuget | five standard RIDs | runtimes/{rid}/native (all) | runtimes/{rid}/native | none |
| jni | five standard RIDs | natives/{rid} (all, customizable) | natives/{rid} | hash |
| macos-app | osx-x64/arm64/universal2 | Contents/Frameworks / Contents/MacOS / Contents/PlugIns | Contents/Resources | none |
| appdir | linux-x64/arm64 | usr/lib / usr/bin / usr/lib | usr/share | none |

Default lookup: ELF per-file $ORIGIN plus relative paths to libraries in its
layout (deduplicated, no absolute build paths); Mach-O relative @loader_path
load commands and configurable install IDs (@rpath/<basename> for public
library IDs in NuGet/JNI/.app). For explicit @rpath refs, ensure matching
relative LC_RPATH per loader context. PE all dependent native binaries flat.
Preset and override validation reject unsupported combos. All paths under the
output root, explicit destination overrides checked against same layout rules.
Caller supplies Info.plist/Resources or AppRun/desktop/icon via extra files;
no jar/nupkg/AppImage creation or app seal.

## Target system policy data

Embed shipped TOML in library, allow compatible policy variants through config.
Each versioned policy has ID, applicable targets, rule IDs/target match semantics,
hard/soft status, reason, version/floor metadata and provenance of exact snapshot.
Hard rules win; conflicting user include/exclude on same dependency is a
configuration error; include overrides a soft exclusion, exclude marks an edge
as an explicitly assumed system dependency (reported as such). User exclusions
are not evidence of actual availability. Plan and check use the same rules.

- linux-gnu: architecture-aware hard glibc/loader family; reviewed standard
  runtime names derived from auditwheel manylinux_2_35. GLIBC version needs
  must not exceed configurable floor (default 2.35); private/unknown glibc
  version requirements fail. Include overrides for non-hard names.
- windows: target architecture and pinned Windows platform library names
  from delvewheel, hard API-set and KnownDLL classification, explicit UCRT
  policy (Windows 10+ target baseline); VC redistributable DLLs from ordered
  redist roots, never host runtime.
- macos: absolute canonical /usr/lib and /System/Library paths on target,
  including shared-cache entries; don't query host filesystem.
- appimage-overlay: reviewed AppImage excludelist soft rules atop linux-gnu.

Source revisions/license review and checksums pinned under
crates/libferry/data/policies/PROVENANCE.md; no runtime download.

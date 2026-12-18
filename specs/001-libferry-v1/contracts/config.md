# Config and preset contract (TOML schema v1)

Strict serde TOML; unknown fields or versions fail. Select a built-in or
custom preset file, then apply config file fields, then explicit CLI flags.
Scalars and lists replace; tables merge fieldwise. Default preset is flat.
No environment lookup or path template/interpolation system. Relative source
paths in config are relative to that file; CLI paths relative to invocation cwd.

| Field | Meaning |
|---|---|
| schema_version | integer 1, required in config/presets |
| target | canonical RID |
| output | new absent host directory |
| seeds | array of path + optional role and relative destination |
| search_roots, redist_roots | ordered host directories of target libraries/VC redist |
| path_mappings | array of target_prefix → host_root for target absolute paths |
| executable_context | optional explicit entry executable path when resolving @executable_path |
| policy | selected IDs, include/exclude basename globs, optional glibc_floor (default 2.35) |
| rename | mode none/suffix/hash; suffix for suffix mode; keep basename globs |
| layout | literal library_dir, executable_dir, plugin_dir and data_dir; Mach-O identity style loader_relative or rpath |
| allow_pe_signature_loss | bool, false by default |
| allow_macho_signature_loss | bool, false by default; permits replacing non-ad-hoc signatures or entitlements |
| extras | array of source path, kind data/plugin, relative destination; data sources may be non-empty directories recursively expanded beneath destination (symlinks rejected), plugin sources must be files |

Use simple basename globs, case-insensitive for PE. Hash is hyphen + first
16 lowercase hex SHA-256 characters of original bytes; suffix is a
filesystem-safe hyphenated string. Insert before native ABI version/extension.
Keep public entry seeds, explicit plugins, VC runtime and signed PE names by
default. Signed PE edits due to changed dependencies still need consent.

## Shipped preset files

Each preset TOML stores literal layout values keyed by each allowed RID. Determine
the requested RID from config/CLI first, select the matching preset table, then
apply config and CLI overrides. No tokens or substitution.
A custom preset uses the same structure. Representative rows:

| Name | Applicable targets | Library / executable / plugin | Data | Rename |
|---|---|---|---|---|
| flat | all five | . / . / . | . | none |
| nuget (example linux-x64) | all five | runtimes/linux-x64/native (all roles) | runtimes/linux-x64/native | none |
| jni (example win-x64) | all five | natives/win-x64 (all roles) | natives/win-x64 | hash |
| macos-app | osx-x64/arm64 | Contents/Frameworks / Contents/MacOS / Contents/PlugIns | Contents/Resources | none |
| appdir | linux-x64/arm64 | usr/lib / usr/bin / usr/lib | usr/share | none |

The NuGet/JNI files explicitly list equivalent literal directories for all five
RIDs. Native Windows closure must remain flat. Derive ELF relative RUNPATH or
Mach-O relative load references from the chosen directories, with configured
Mach-O install ID style. Reject unsupported target/preset or unsafe destinations.
Caller supplies Info.plist/AppRun/resources as extras and constructs archives.

## System policy data

- linux-gnu: hard glibc/loader family exclusion, reviewed architecture-aware
  standard runtime names from auditwheel manylinux_2_35, configurable glibc floor.
- windows: delvewheel-based target DLL names, hard API-set/KnownDLL, UCRT
  (Windows 10+); bundle VC runtime from explicit redist roots.
- macos: target system /usr/lib and /System/Library paths.
- appimage-overlay: reviewed AppImage soft exclusion overlay for appdir.

Vendor versioned policy data with upstream exact revisions, source hashes, licenses and rationale
in docs/policies.md. No runtime downloads. Hard exclusions cannot be overridden;
user includes/excludes override soft rules, conflicting rules fail. Use the same
policy in plan and check; explicit exclusions are assumptions, not proof of
availability.

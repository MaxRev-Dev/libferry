# System-library policy provenance

## linux-gnu (schema 1)

Derived from auditwheel **6.8.2**, commit
`26d25b5fa7fff2fe976a7c7c00423dcdc1334349`,
[manylinux-policy.json](https://github.com/pypa/auditwheel/blob/26d25b5fa7fff2fe976a7c7c00423dcdc1334349/src/auditwheel/policy/manylinux-policy.json),
SHA-256 `104863eb197685edf6407a51ccde6cbd906be736efb959a991a60d102f1ccf96`.
[MIT license](https://github.com/pypa/auditwheel/blob/26d25b5fa7fff2fe976a7c7c00423dcdc1334349/LICENSE)
(SHA-256 `6c82c42d1770fe7595c526882efe6dd28bcde32a1079be369d6d6bd73b653f9b`);
the applicable MIT notice is in
[`AUDITWHEEL-LICENSE`](../crates/libferry/data/policies/AUDITWHEEL-LICENSE).

Reviewed the manylinux_2_35 whitelist and the x86_64/aarch64 GLIBC version
lists. The default maximum required GLIBC version is 2.35, with numeric
comparison (including patch versions) and a configurable floor. The two
architecture-specific version sets from that snapshot are checked for
requirements up through 2.35; higher explicitly chosen floors use numeric
comparison above the reviewed range. Exclude glibc
and its loader family unconditionally; libnss, libthread_db and the loader
names supplement the upstream list. Declare the interpreter path for each
supported GNU target. Soft-exclude only the standard compiler runtimes
(libatomic, libgcc_s and libstdc++). Do not assume graphical, GLib, zlib or
Expat libraries exist on an arbitrary glibc host: unlike a manylinux Python
wheel, this general-purpose bundler should stage those dependencies unless
the caller excludes them. System exclusions are availability assumptions, not
runtime verification. Requirements above GLIBCXX 3.4.30 or CXXABI 1.3.13
produce warnings, reflecting the Ubuntu 22.04 GCC 12 libstdc++ baseline.
Other runtime requirements remain the caller's responsibility.

The reviewed policy is shipped locally; no downloads occur at runtime.
The retained AUDITWHEEL-LICENSE and DELVEWHEEL-LICENSE files are extracts
of the applicable notices, so their file hashes differ from the upstream
license file hashes recorded here.

## windows (schema 1; Windows 10+ x64)

Derived from delvewheel 1.13.4's published
[sdist](https://pypi.org/project/delvewheel/1.13.4/#files)
(SHA-256 `e86970563bb34d11e705ccadc6cec9e261f29be065aebd82448e2bf87dae509d`),
`delvewheel/_dll_list.py` (SHA-256
`6c7267dfac717c56f35925d6b338e5800b5ca4c1ba593066b08a986f93f41c2f`).
The x64 common Windows system list is a soft exclusion; hard exclusions
include API sets, KnownDLLs/common core loader components and UCRT. API-set
hard exclusions use the `api-ms-win-*.dll` and `ext-ms-*.dll` prefixes, not
all DLL names starting with `api-`. VC redistributable patterns are removed from soft exclusions and kept from
renaming. Do not adopt Python-specific or optional-import exceptions.
Explicit roots (including VC redist roots) supply non-system DLLs.
[MIT notice](../crates/libferry/data/policies/DELVEWHEEL-LICENSE) (original source
SHA-256 `e43d93da16aa3b61ef0969fff2130b135984859a05664fbce423ad126688c5d3`).

## windows (schema 1; Windows 10+ arm64)

[`windows-arm64.toml`](../crates/libferry/data/policies/windows-arm64.toml) comes
from the same delvewheel file as the x64 rules, but from its `ignore_names_arm64`
list: the Arm64 DLL and DRV files in System32 of Windows 10 and 11. The hard rules
and the kept Visual C++ patterns are the x64 ones, except that `difxapi.dll` is
left out because the Arm64 list does not have it. Every other name in the list is
a soft rule, 2735 in total. Unlike in the x64 rules, this includes seven Windows
files whose names match the Visual C++ patterns: `mfc42.dll`, `mfc42u.dll`,
`mfcaptureengine.dll`, `mfcore.dll`, `mfcsubs.dll`, `msvcp110_win.dll` and
`msvcp60.dll`. The policy ID is `windows` for both; the target selects the data.

## macos (schema 1)

Derived from delocate 0.13.0, revision
`86bae8390cb951362ae0910365a143542f60ba70`,
[`delocating.py`](https://github.com/matthew-brett/delocate/blob/86bae8390cb951362ae0910365a143542f60ba70/delocate/delocating.py)
(SHA-256 `9ed623c7d62fcac641ed0cd2f8a204fd0e1677bb069a6cf11adb78ea7a63afd4`).
Use narrower component-boundary prefixes `/usr/lib/` and
`/System/Library/` rather than all of `/System`. These soft exclusions
describe system availability without querying the host filesystem.
[BSD-2-Clause notice](../crates/libferry/data/policies/DELOCATE-LICENSE)
(SHA-256 `25d6b9a3f3735008222e7d93e0955ce796be2ca4ad288ab081537d2beb1d7a9f`).

## appimage-overlay (schema 1)

Derived from pkg2appimage's
[excludelist](https://github.com/AppImageCommunity/pkg2appimage/blob/c6b215fdd8b3d4df8de5e78debbe34ebea454259/excludelist)
at revision `c6b215fdd8b3d4df8de5e78debbe34ebea454259`
(SHA-256 `50db0f894f34b169c47a5cbc0c17dbab61e9edebca5bc8269a1e6ac1bf4bdad9`).
The [MIT notice](../crates/libferry/data/policies/APPIMAGE-LICENSE)
has SHA-256 `d7308d4f07cf98da3b2073c116378a0681e5bf28693ac7e9b538316564c6706a`.

The overlay retains active filename entries, removes duplicates within the
upstream list and omits entries already hard-excluded by linux-gnu (including
legacy glibc libcidn). The two overlaps with linux-gnu soft rules,
`libstdc++.so.6` and `libgcc_s.so.1`, remain in the overlay. These are soft exclusions, including
graphics-driver libraries, desktop and audio components, and assumed base
libraries. They apply by default only to the AppDir preset; user includes can
override them, and custom configurations can remove the overlay entirely
by selecting just linux-gnu. No host library presence is inferred or
checked, and no data is fetched at runtime. Use on intended AppImage
desktop distributions, not as a generic Linux dependency availability guarantee.

## Updating policy data

1. Choose an exact upstream version or commit and record the source URL,
   SHA-256 and license. Download for review only; never fetch policies at
   runtime.
2. Review changes against the target loader contract. Keep mandatory
   glibc/loader and Windows API-set/KnownDLL rules non-overridable;
   soft exclusions are assumptions that consumers can override with
   `[policy]` include/exclude basename globs.
3. Update the appropriate versioned TOML under
   `crates/libferry/data/policies/`, its retained upstream notice, this
   provenance document and the third-party inventory. Do not silently
   expand a policy to cover dependencies that merely exist on the host.
4. Increment `POLICY_DATA_VERSION` in `crates/libferry/src/model.rs` whenever
   policy data changes, so saved plans are rejected with a replanning instruction.
   Data for a new target does not count, because no saved plan can use it.
5. Run the focused contract, format, preset, and optional real-package
   tests, then the native CI matrix. Regenerate saved plans if policy
   decisions change.

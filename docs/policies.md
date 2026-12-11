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
runtime verification. Consumer runtime requirements beyond GLIBC (e.g.
GLIBCXX) remain the caller's responsibility.

The reviewed policy is shipped locally; no downloads occur at runtime.

## windows (schema 1; Windows 10+ x64)

Derived from delvewheel 1.13.4's published
[sdist](https://pypi.org/project/delvewheel/1.13.4/#files)
(SHA-256 `e86970563bb34d11e705ccadc6cec9e261f29be065aebd82448e2bf87dae509d`),
`delvewheel/_dll_list.py` (SHA-256
`6c7267dfac717c56f35925d6b338e5800b5ca4c1ba593066b08a986f93f41c2f`).
The x64 common Windows system list is a soft exclusion; hard exclusions
include API sets, KnownDLLs/common core loader components and UCRT. VC
redistributable patterns are removed from soft exclusions and kept from
renaming. Do not adopt Python-specific or optional-import exceptions.
Explicit roots (including VC redist roots) supply non-system DLLs.
[MIT notice](../crates/libferry/data/policies/DELVEWHEEL-LICENSE) (original source
SHA-256 `e43d93da16aa3b61ef0969fff2130b135984859a05664fbce423ad126688c5d3`).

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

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

# Third-party notices

libferry is licensed under MIT OR Apache-2.0; these licenses are in
`LICENSE-MIT` and `LICENSE-APACHE`.

## LIEF

LIEF (https://github.com/lief-project/LIEF), including the Rust bindings,
is licensed under Apache-2.0. LIEF is linked statically into the release CLI;
redistributions must include the applicable LIEF licenses, copyright and
NOTICE text, including notices for its embedded third-party components.

## Policy data

The Linux policy includes data derived from auditwheel 6.8.2 (MIT); retain
[its MIT notice](crates/libferry/data/policies/AUDITWHEEL-LICENSE) and
[policy provenance](docs/policies.md) in distributions.

The v1 policy snapshots will be derived from auditwheel, delvewheel,
delocate-style system paths and the AppImage exclusion list. Before vendoring
each snapshot, record its exact upstream version/revision, source hash,
license and redistribution notices in `docs/policies.md`, and retain any
required upstream license text and attribution in distributions.

This is an initial notice inventory. Complete applicable third-party notices
and license texts for all distributed dependencies before releasing artifacts.

The Windows and macOS policy snapshots are derived from delvewheel (MIT)
and delocate (BSD-2-Clause), respectively. Their notices are included in
`crates/libferry/data/policies/DELVEWHEEL-LICENSE` and
`crates/libferry/data/policies/DELOCATE-LICENSE`; see `docs/policies.md`
for provenance.

The AppImage overlay is derived from pkg2appimage's MIT-licensed
excludelist. Retain
[its MIT notice](crates/libferry/data/policies/APPIMAGE-LICENSE) and the
revision, hash and rationale in [policy provenance](docs/policies.md).

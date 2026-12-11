# Third-party notices

libferry is licensed MIT OR Apache-2.0 (see [LICENSE-MIT](LICENSE-MIT)
and [LICENSE-APACHE](LICENSE-APACHE)). Distributed binaries also contain
the following third-party software and policy data.

## LIEF

[LIEF 1.0.0](https://github.com/lief-project/LIEF/tree/1.0.0), including the
Rust bindings, is Apache-2.0 licensed. Copyright 2017 - 2026 R. Thomas and
Quarkslab. The statically linked library uses vendored C++ dependencies.
The upstream license and applicable vendored license texts are retained in
[LIEF-THIRD-PARTY.txt](licenses/LIEF-THIRD-PARTY.txt).

## Rust dependencies

[apple-codesign 0.29.0](https://crates.io/crates/apple-codesign/0.29.0) by
Gregory Szorc is MPL-2.0 licensed. The unmodified source is available from
the [versioned crate archive](https://crates.io/api/v1/crates/apple-codesign/0.29.0/download).
The MPL-2.0 text, other Rust dependency notices (including bundled native
AWS-LC and ring notices) and versioned source archive locations are in
[RUST-DEPENDENCIES.txt](licenses/RUST-DEPENDENCIES.txt), compiled from
the locked normal dependencies across the five supported release hosts.
Dependency licenses are unchanged by libferry's dual license.

## Vendored policy data

| Upstream | License and retained notice |
|---|---|
| auditwheel 6.8.2 | [MIT](crates/libferry/data/policies/AUDITWHEEL-LICENSE) |
| delvewheel 1.13.4 | [MIT](crates/libferry/data/policies/DELVEWHEEL-LICENSE) |
| delocate 0.13.0 | [BSD-2-Clause](crates/libferry/data/policies/DELOCATE-LICENSE) |
| pkg2appimage excludelist | [MIT](crates/libferry/data/policies/APPIMAGE-LICENSE) |

See [policy provenance](docs/policies.md) for exact sources, revisions,
hashes and adaptation rationale.

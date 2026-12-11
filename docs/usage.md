# Building and testing libferry

The workspace uses Rust 1.100.1, pinned in `rust-toolchain.toml`. On a macOS host
using Homebrew rustup, add the toolchain to the current shell's PATH if necessary:

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
```

If the installed `stable` toolchain reports exactly Rust 1.100.1 (check
`rustc +stable --version`) but rustup does not have the numeric toolchain
name, run `export RUSTUP_TOOLCHAIN=stable` first to use the existing
installation without downloading another copy.

```sh
cargo --version
cargo build --workspace --locked
cargo test --workspace --locked
```

LIEF 1.0.0 is built with lief-build's ordinary precompiled static-library
download. A developer who already has a matching precompiled LIEF installation
can set `LIEF_RUST_PRECOMPILED` to its local directory instead. The CLI still
depends on host runtime libraries; it is not a fully static executable.

The initial cold workspace build (including dependency download) on
aarch64-apple-darwin with Rust 1.100.1 took 110.74 seconds and successfully
downloaded LIEF 1.0.0's prebuilt static library without a local override.
That measurement includes apple-codesign's default notarization features,
subsequently disabled because notarization is out of scope for v1.

## Local Linux arm64 tests from macOS

With Docker available, run the workspace tests on Linux arm64:

```sh
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work \
  -e CARGO_TARGET_DIR=/tmp/libferry-target rust:1-bookworm \
  cargo test --workspace --locked
```

Matching native Linux, macOS and Windows load tests will run in native CI.
Use only the committed trusted fixtures for runtime loading. To regenerate the
fixtures on macOS, use Zig 0.15.2 and lipo:

```sh
crates/libferry/tests/fixtures/build.sh
```

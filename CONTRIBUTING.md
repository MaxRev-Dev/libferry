# Contributing

System library rules have their own update steps, in
[policies](docs/policies.md#updating-policy-data).

## Build

Install Rust with [rustup](https://rustup.rs/). `rust-toolchain.toml` selects the
pinned version.

```sh
cargo build --workspace --locked
cargo install --locked --path crates/libferry-cli
```

The LIEF 1.0.0 build downloads a precompiled static library.
`LIEF_RUST_PRECOMPILED` may point to a compatible local copy instead. The
resulting command-line tool is not fully static. Linking LIEF uses a lot of
memory; use `-j1` or `-j2` if the build runs out.

## Tests

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked -- --nocapture
cargo build --workspace --locked
```

CI runs on native machines for all five targets.

### Docker

To test Linux arm64 from macOS, build one job at a time to limit memory use:

```sh
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work \
  -e CARGO_HOME=/work/target/linux-cargo \
  -e CARGO_TARGET_DIR=/work/target/linux-target rust:1-bookworm \
  cargo test --workspace --locked -j1 -- --nocapture
```

### Fixtures

The small test binaries are committed, so tests need no extra tools. To rebuild
them, run `crates/libferry/tests/fixtures/build.sh` with Zig 0.15.2 and `lipo`
(macOS). Tests cover preparing bundles for every format, loading moved native
bundles, bad edits, changed sources, unsafe destinations, identity mismatches and
preset layouts.

### GDAL cache tests

Extra tests use real GDAL packages from the local NuGet cache:
`~/.nuget/packages/maxrev.gdal.*runtime*/VERSION/runtimes/RID/native`. The default
version is `3.13.3.580`; set `GDAL_VERSION` to change it. Missing packages are
skipped, and `--nocapture` shows which.

- In Docker, mount the cache before the image name:
  `-v "$HOME/.nuget/packages:/root/.nuget/packages:ro"`.
- The Windows package lacks `vcomp140.dll`. Set `LIBFERRY_TEST_REDIST_ROOT` to a
  trusted x64 Visual C++ redistributable folder (mount it read-only in Docker).
  Without it, the test only checks that the missing import is refused.
- CI downloads and verifies the packages, sets `LIBFERRY_TEST_RID` to its target,
  and sets `LIBFERRY_REQUIRE_REAL=1` so missing fixtures fail. Windows CI also
  loads the bundled GDAL DLL, and Linux and macOS CI load the bundled libraries.

### Comparing with a package

With the Python package `lief` installed:

```sh
python scripts/compare-gdal.py OUTPUT_NATIVE_DIR PACKAGE_NATIVE_DIR
```

It compares file lists, library names and dependencies, and expects renames with
the suffix `-vendor` (change with `--suffix`). It exits 1 on other differences
unless you pass `--allow-differences`. It does not compare data files and does
not replace `libferry check`.

## Release archives

The manually started `release.yml` workflow builds `libferry-RID.tar.gz` for each
system, with a SHA-256 file and license notices. It copies `docs/policies.md`
into the archive, so keep that path. No release has been published.

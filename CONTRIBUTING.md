# Contributing

System library rules have their own update steps, in
[policies](docs/policies.md#updating-policy-data).

## Design rules

- The library does the work. The command line only turns arguments into calls.
- Never run an input binary or ask the host's loader. Follow the target's own
  loader rules, and report what is unclear instead of guessing.
- `apply` carries out the saved plan and nothing else.
- Read every edited file again and compare it with the plan.
- System library rules and package layouts are data files, not code.
- Start a fix or feature with a failing test on a small real binary.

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
memory; use `-j1` or `-j2` if the build runs out. Building on Windows ARM also
needs `clang` and `clang-cl`, for the cryptography dependencies.

## Tests

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked -- --nocapture
cargo build --workspace --locked
```

CI runs on native machines for all six targets.

Tests that need the private parts of the library are in `crates/libferry/src/tests`.
The others use the public API and are in `crates/libferry/tests`.

### Packages

`python3 scripts/test-packages.py` (Python 3.12) makes both crates.io packages, unpacks
them outside the repository, and builds and tests them there. It uploads nothing. CI
runs it too. The package of the command line has no tests, because they use the
library's test binaries; the script adds them.

Each package needs its own copy of `LICENSE-MIT` and `LICENSE-APACHE`. A test fails if
a copy differs from the file at the root.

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
them, run `crates/libferry/tests/fixtures/build.sh` on macOS with Zig 0.15.2,
`lipo` and Apple clang. Tests cover preparing bundles for every format, loading moved native
bundles, bad edits, changed sources, unsafe destinations, identity mismatches and
preset layouts.

`fixtures/plans` holds plans saved by the v0.3.0 release. They prove that newer versions
still read them, so never regenerate them. Add plans of a newer version beside them when
plans get new content.

### Real-world tests

libferry is not tied to any project. GDAL is the large real-world test case, with
about 70 libraries per platform. Extra tests use its packages from the local NuGet
cache:
`~/.nuget/packages/maxrev.gdal.*runtime*/VERSION/runtimes/RID/native`. The default
version is `3.13.3.580`; set `GDAL_VERSION` to change it. Missing packages are
skipped, and `--nocapture` shows which.

- In Docker, mount the cache before the image name:
  `-v "$HOME/.nuget/packages:/root/.nuget/packages:ro"`.
- The Windows package lacks `vcomp140.dll`. Set `LIBFERRY_TEST_REDIST_ROOT` to a
  trusted x64 Visual C++ redistributable folder (mount it read-only in Docker).
  Without it, the test only checks that the missing import is refused.
- GDAL has no `win-arm64` package. That CI job bundles the x64 package and
  Microsoft's Arm64 Visual C++ runtime instead. To test the runtime yourself, set
  `LIBFERRY_TEST_ARM64_REDIST_ROOT` to a folder with its DLLs.
- CI downloads and verifies the packages, sets `LIBFERRY_TEST_RID` to its target,
  and sets `LIBFERRY_REQUIRE_REAL=1` so missing fixtures fail. The `win-x64` job
  also loads the bundled GDAL DLL, and Linux and macOS CI load the bundled
  libraries. Both Windows jobs fail if they cannot load the small test DLLs.

### Comparing with a package

With the Python package `lief` installed:

```sh
python scripts/compare-bundles.py OUTPUT_NATIVE_DIR PACKAGE_NATIVE_DIR
```

It compares file lists, library names and dependencies, and expects renames with
the suffix `-vendor` (change with `--suffix`). It exits 1 on other differences
unless you pass `--allow-differences`. It does not compare data files and does
not replace `libferry check`.

## Releases

1. Set the version in `Cargo.toml` and the version of the `libferry` dependency in
   `crates/libferry-cli/Cargo.toml`. A test fails if they differ. Update `Cargo.lock`
   and `CHANGELOG.md`, and merge. Wait for CI on `main`.
2. Push a tag with the same version, for example `v0.1.0`.
3. `release.yml` builds `libferry-RID.tar.gz` for each system, with a SHA-256 file
   and license notices, and attaches them to a draft GitHub release.
4. Review the draft, then publish it.
5. Publish the crates by hand. The owner of the crates does this. Check out the tag and
   look at the files that would be published:

   ```sh
   git fetch --tags
   git switch --detach v0.1.0   # the new tag
   git status --short   # must print nothing
   cargo package --list -p libferry
   cargo package --list -p libferry-cli
   ```

   Then log in with a crates.io token and publish the library first. The command line
   needs the new library version, so it cannot be published before:

   ```sh
   cargo login
   cargo publish --locked -p libferry
   cargo publish --locked -p libferry-cli
   cargo logout
   ```

   A published version cannot be replaced, only yanked.
6. Look at `https://docs.rs/crate/libferry/VERSION/builds`. docs.rs has no network, so
   `package.metadata.docs.rs` in the library's `Cargo.toml` stops LIEF's download.
   `scripts/test-packages.py` builds the documentation with the same arguments and
   without access to the download.

Starting `release.yml` by hand only builds the archives. It copies
`docs/policies.md` into them, so keep that path.

# libferry

Copies a native program or library, together with the shared libraries it needs,
into one folder that you can move elsewhere. It reads and edits Linux (ELF), macOS
(Mach-O) and Windows (PE) files, for x64 and Arm64, and each of these systems can
prepare bundles for the others. It never runs the files.

This is the Rust library. The command-line tool is in the
[`libferry-cli`](https://github.com/MaxRev-Dev/libferry/tree/main/crates/libferry-cli)
crate.

```rust,no_run
use libferry::config::{ConfigPatch, Preset, Seed};
use libferry::{Config, Target};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings = ConfigPatch {
        target: Some(Target::LinuxX64),
        output: Some("bundle".into()),
        seeds: Some(vec![Seed::new("build/libapp.so")]),
        search_roots: Some(vec!["sysroot/lib".into()]),
        ..Default::default()
    };
    let folder = std::env::current_dir()?;
    let config = Config::merge(&Preset::flat()?, None, settings, &folder)?;

    let plan = libferry::plan(&config)?;
    libferry::apply(&plan)?;
    assert!(libferry::check(&plan.config)?.success());
    Ok(())
}
```

These pages describe the `main` branch, which can be ahead of the published version:

- [Library guide](https://github.com/MaxRev-Dev/libferry/blob/main/docs/library.md)
- [Limits](https://github.com/MaxRev-Dev/libferry/blob/main/docs/limits.md)
- [Changelog](https://github.com/MaxRev-Dev/libferry/blob/main/CHANGELOG.md)

## Building

The build downloads a precompiled copy of [LIEF](https://lief.re), so it needs network
access. Set `LIEF_RUST_PRECOMPILED` to a folder with the unpacked LIEF 1.0.0 archive
for your system to build without it. Building on Windows on Arm also needs `clang` and
`clang-cl`.

`cargo doc --open` shows the API reference. For published versions it is on docs.rs.

## License

MIT OR Apache-2.0, at your choice. The system library lists come from other projects,
see `THIRD-PARTY-NOTICES.md` in this crate.

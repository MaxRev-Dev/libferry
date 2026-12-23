# libferry-cli

`libferry` is a command-line tool that copies a native program or library, together
with the shared libraries it needs, into one folder that you can move elsewhere. It
reads and edits Linux (ELF), macOS (Mach-O) and Windows (PE) files, for x64 and Arm64,
and each of these systems can prepare bundles for the others. It never runs the files.

```sh
libferry plan --target linux-x64 --seed build/libapp.so --search-root sysroot/lib \
  --output bundle --plan-file plan.json
libferry apply --plan-file plan.json
libferry check --target linux-x64 --output bundle
```

These pages describe the `main` branch, which can be ahead of the published version.
`libferry --help` describes the installed one.

- [Command line guide](https://github.com/MaxRev-Dev/libferry/blob/main/docs/cli.md)
- [Configuration files and presets](https://github.com/MaxRev-Dev/libferry/blob/main/docs/configuration.md)
- [Limits](https://github.com/MaxRev-Dev/libferry/blob/main/docs/limits.md)

## Installing

Programs for Linux, macOS and Windows are attached to the
[releases](https://github.com/MaxRev-Dev/libferry/releases/latest).

To build from source, see the
[install instructions](https://github.com/MaxRev-Dev/libferry#install). The build
downloads a precompiled copy of [LIEF](https://lief.re), so it needs network access.
Building on Windows on Arm also needs `clang` and `clang-cl`.

To use libferry from Rust, see the
[`libferry`](https://github.com/MaxRev-Dev/libferry/tree/main/crates/libferry) crate.

## License

MIT OR Apache-2.0, at your choice.

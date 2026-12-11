# LIEF Rust spike (2026-12-11)

Verdict: **GO with caveats.** The `lief` Rust crate exposes every edit operation the Python spike used, and cross-host ad-hoc signing from Linux works.

Inputs: real gdal.netcore 3.13.3.580 runtime packages (linux-arm64, osx-arm64, win-x64), edited inside a `rust:1-bookworm` linux/aarch64 container. No Rust toolchain on the macOS host.

## Environment and build

- Crates: `lief` 1.0.0 (`lief-ffi`, `lief-build` 1.0.0), `apple-codesign` 0.29.0 (`rcodesign`).
- `lief-build` downloads a prebuilt static LIEF from GitHub releases; `aarch64-unknown-linux-gnu` is in the prebuilt list. `LIEF_RUST_PRECOMPILED` points at a local copy for offline builds.
- Cold build 1m10s, rebuild 53s, release binary 4.6 MB. LIEF is statically linked; `ldd` shows only libstdc++, libgcc_s, libm, libc, ld.so.
- `rcodesign` install via cargo took 2m49s.

## Rust API used

- ELF: `elf::Binary::parse`, `dynamic_entries()`, `write`; `Entries::Library(l).set_name` (DT_NEEDED); `Entries::SharedObject(s).set_name` (SONAME); `Entries::RunPath(r).set_runpath(&str)` (also `set_runpath_with_value(&[&str])`).
- Mach-O: `macho::FatBinary::parse` / `iter()` / `write` (works for thin arm64); `Binary::commands()` -> `Commands::Dylib(d)` with `command_type()` matched against `IdDylib` -> `Dylib::set_name` (LC_ID_DYLIB); `Binary::libraries()` -> `Dylib::set_name` (LC_LOAD_DYLIB); `Binary::remove_signature()`.
- PE: `pe::Binary::parse`, `imports()`, `Import::set_name`; `pe::builder::Config { imports: true, ..Default::default() }` + `write_with_config`.
- No byte patching needed.

## Results

| Operation | Python spike | Rust spike |
|---|---|---|
| ELF DT_NEEDED rename (same length, 58 chars) | pass | pass (`readelf -d`) |
| ELF SONAME | pass | pass |
| ELF RUNPATH `$ORIGIN` | pass | pass |
| ELF size change | none | none |
| ELF parse + write time (libgdal) | 1.1 s | 1.2-1.3 s |
| ELF load test | not run | **pass** (container, run from `/` so only `$ORIGIN` resolves deps) |
| Mach-O ID + LOAD rename (short, 79 chars), remove signature | pass | pass |
| Mach-O re-sign | host `codesign` | **`rcodesign` on Linux, pass** (`codesign -v` OK on macOS, `Signature=adhoc`) |
| Mach-O load test | pass | pass (macOS host, `GDALVersionInfo` = 3.13.3) |
| PE import rename (same length, 46 chars) | pass | pass (`llvm-objdump -p`, 59 imports kept) |
| PE layout change | new `.idata`, +111,616 bytes | same (6 -> 7 sections) |
| PE load test | not run | not run (no Windows runner) |

## Caveats

1. PE is not load-tested. LIEF rebuilds the whole import table into a new `.idata` section even for same-length renames, and drops Authenticode signatures leaving a stale certificate entry and checksum. gdal.netcore's `PeImportRenamer.cs` patches names in place, refuses signed inputs and recomputes the checksum. A Windows `LoadLibrary` test is the remaining gate.
2. LIEF re-emits large parts of ELF files (~10% of bytes differ). Only libgdal and one dependency were load-tested.
3. Builds need network access to fetch prebuilt LIEF unless the artifact is vendored; targets missing from the prebuilt list need a source build (untested).
4. API ergonomics: `write` returns `()` (no error reporting), `LoadCommandTypes` lacks `PartialEq`, iterators yield owned FFI wrappers.
5. Not tested: x86_64 ELF/Mach-O, fat Mach-O, multiple dependencies per format.

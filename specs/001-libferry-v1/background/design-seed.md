# libferry design seed

Input for the Spec Kit steps (`speckit-constitution`, `speckit-specify`, `speckit-plan`). Decisions here were made with the maintainer on 2026-12-11; research backing them is in `specs/001-libferry-v1/background/research/`.

## Problem

Projects that ship prebuilt native libraries must collect each library's transitive shared-library dependencies, drop system libraries, copy the rest next to it, and rewrite how the libraries find each other so the folder works anywhere. Python has auditwheel (ELF), delocate (Mach-O) and delvewheel (PE), but they only accept wheels. Every other ecosystem (NuGet, Maven/JNI, npm prebuilds, C/C++ app bundles) re-implements this per platform with ldd/otool/dumpbin scripts. No maintained tool does discover + copy + relink for PE, ELF and Mach-O on a plain folder (`specs/001-libferry-v1/background/research/existing-tools-survey.md`).

## Audience (both equally)

1. Binding packagers: projects shipping native libs inside another ecosystem's package (NuGet `runtimes/<rid>/native`, JNI jars, npm prebuilds, Go cgo, Rust crates).
2. App bundlers: C/C++ applications shipping a relocatable folder, macOS `.app`, or Linux AppDir/AppImage.

First real consumer: gdal.netcore (GDAL + PROJ + GEOS + ~40 transitive libs, 5 RIDs). Its current pipeline is documented in `specs/001-libferry-v1/background/research/gdal-netcore-current-pipeline.md` and is the acceptance baseline.

## Decisions

- Name: libferry. License: MIT OR Apache-2.0.
- Language: Rust. Library crate with a thin CLI on top; distributed as a single static binary (GitHub releases, Homebrew, cargo), optionally wrapped for PyPI/npm/NuGet later.
- Binary engine: LIEF Rust crate 1.x (parse + edit PE, ELF, Mach-O from any host), behind an editing-backend trait. Validated on real binaries (`specs/001-libferry-v1/background/research/lief-spike-rust.md`).
- macOS signing: `apple-codesign` crate for ad-hoc signing from any host (validated from Linux), with system `codesign` as an alternative backend.
- Architecture: plan, then apply, then check.
  - `plan`: from seed binaries + per-target search roots, build the dependency graph by emulating each OS loader's search rules (never running ldd/otool/dumpbin or the host loader), apply preset + config, emit a JSON plan (included libs, sources, new names, every edit, every signing step).
  - `apply`: execute a plan through the editing and signing backends.
  - `check`: verify any output folder against the preset's rules.
- Presets are data (config files), not code. Built-ins are shipped config files; users can write their own.

## v1 scope

Core: discover, exclude system libs, copy, rewrite lookup paths (RUNPATH `$ORIGIN`, `@loader_path`/`@rpath`, flat folder on Windows), macOS re-sign.

Also in v1:
- Rename bundled libs (fixed suffix such as gdal.netcore's `-maxrev`, or content hash like auditwheel/delvewheel), with per-library exceptions (e.g. libgdal, `*_wrap`, libgomp stay unrenamed).
- `check` command: unresolved deps, leaked system libs, Linux glibc floor, unsigned/invalid Mach-O, import names not matching files on disk.
- Any-host bundling: prepare any target from any OS (explicit per-target search roots; handles fat Mach-O slices).
- Built-in presets: NuGet runtimes, JNI/Maven jar, macOS `.app`, Linux AppDir/AppImage.
- Explicit extra files that import scanning cannot find: dlopen'd plugins, data files (e.g. PROJ `proj.db`).

## Known constraints from research

- Windows has no rpath: dependencies sit flat next to the loading DLL; API-set DLLs, KnownDLLs and the VC runtime need an explicit policy.
- LIEF rebuilds the PE import table into a new section (+~111 KB on gdal.dll) and drops Authenticode signatures; gdal.netcore's in-place renamer avoids both. Plan: an in-place PE import renamer backend for names that fit, LIEF rebuild as fallback, refuse or re-sign signed inputs. Needs a Windows load test.
- Mach-O edits invalidate signatures (must re-sign); long install names can exhaust header padding.
- Linux: never bundle glibc/ld.so family; use a manylinux-style allowlist as the model; every bundled lib needs its own `$ORIGIN` (RUNPATH is not inherited).
- LIEF `write` returns no error; libferry must re-parse outputs to verify edits.
- LIEF prebuilt artifacts are fetched at build time; release CI must vendor or cache them.

## Open questions for clarify/plan

- Target naming: .NET-style RIDs (`linux-x64`), Rust triples, or own `os-arch` scheme.
- Config format details (TOML assumed) and plan JSON schema versioning.
- Rename default per preset (none vs suffix vs hash).
- Exact system-library policy sources (auditwheel manylinux policy, delvewheel Windows list, AppImage excludelist) and how they are vendored.

## Acceptance

For each gdal.netcore RID, `libferry plan` + `apply` on the vcpkg/build output reproduces the current packaged file list and import/needed tables (diff-clean or with explained differences), and the packages pass gdal.netcore's existing load/smoke tests on Linux, macOS and Windows.

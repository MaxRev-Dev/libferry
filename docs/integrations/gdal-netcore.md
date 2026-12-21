# gdal.netcore mapping

> **Draft.** The side-by-side trial is in progress. No integration has shipped,
> and nothing here has been accepted by gdal.netcore.

## Trial status (2026-12-21)

gdal.netcore's own `verify` and `smoke` scripts pass on libferry output for GDAL
3.13.3 on `linux-x64`, `linux-arm64`, `osx-x64` and `osx-arm64`. The x64 runs were
emulated. On `win-x64`, all 70 DLLs are byte-identical to the output of
gdal.netcore's own renamer, but they have not been loaded on Windows, and Windows
tools have not been tried.

The input was published packages from before gdal.netcore started renaming
libraries, not fresh build output.

gdal.netcore should keep its own `verify` step: `libferry check` does not report
an old, unrenamed copy of a library left beside the renamed one.

This page describes how libferry would take over the copy, rename and verify
steps of [gdal.netcore](https://github.com/MaxRev-Dev/gdal.netcore). It is based
on gdal.netcore main `04e435b` and release `v3.13.4.700`. The older
[pipeline research](../../specs/001-libferry-v1/background/research/gdal-netcore-current-pipeline.md)
predates two changes: HDF4 is now built from source (#305), and the
GisInternals SDK is gone (#307).

## What has to match

| gdal.netcore today | libferry |
|---|---|
| Libraries renamed with `-maxrev` | `--rename suffix --suffix=-maxrev` |
| `libgdal` and `*_wrap` keep their names | List them as seeds; seeds are never renamed |
| `libgomp` keeps its name on Linux | `--keep 'libgomp.so.*'` |
| Flat `runtimes/RID/native` | `--preset nuget` |
| `proj.db` in `native/maxrev.gdal.core.libshared` | A data [extra](../configuration.md#extra-files) |
| glibc floor 2.35 | Default `glibc_floor` |

`plan` and `apply` need files from before the rename step. Current packages are
already renamed, so they can only be used to try `check`. Older ones such as
`3.13.3.580` are not renamed and work for a first try.

## Linux

`gdal-netcore.toml`, with placeholder paths to change:

```toml
schema_version = 1
target = "linux-x64"
search_roots = ["/build/gdal/lib", "/build/proj/lib", "/build/vcpkg/lib"]

[[seeds]]
path = "/build/gdal/lib/libgdal.so.39"
[[seeds]]
path = "/build/gdal/swig/csharp/libgdal_wrap.so"
[[seeds]]
path = "/build/gdal/swig/csharp/libgdalconst_wrap.so"
[[seeds]]
path = "/build/gdal/swig/csharp/libogr_wrap.so"
[[seeds]]
path = "/build/gdal/swig/csharp/libosr_wrap.so"

[[extras]]
source = "/build/proj/share/proj/proj.db"
kind = "data"
destination = "runtimes/linux-x64/native/maxrev.gdal.core.libshared/proj.db"

[rename]
mode = "suffix"
suffix = "-maxrev"
keep = ["libgomp.so.*"]
```

The seed file names must match what your build produces; the wrapper names above
are those in the published packages. Add tools such as `gdalinfo` as further
seeds.

```sh
libferry plan --preset nuget --config gdal-netcore.toml \
  --output "$WORK/linux" --plan-file "$WORK/linux.json"
libferry apply --plan-file "$WORK/linux.json"
libferry check --preset nuget --config gdal-netcore.toml \
  --output "$WORK/linux"
```

Differences to watch:

- **Library search path.** gdal.netcore libraries have the RUNPATH
  `$ORIGIN:$ORIGIN/runtimes/<rid>/native` and tools have none. libferry writes
  `$ORIGIN` for a flat folder, tools included, and this is not configurable. The
  .NET layouts tried on `linux-arm64` did not need the second entry.
- **System libraries.** The two projects keep separate lists. For example,
  gdal.netcore treats `libcrypt` as a system library and libferry's `linux-gnu`
  policy does not. Compare the plan with the current package, and use
  `[policy] exclude` where needed.

## macOS

No `--keep` is needed, because seeds keep their names. Use the macOS file names
and `target = "osx-arm64"` or `"osx-x64"`.

gdal.netcore requires `libgdal` to have the install ID (the name other files use
to load it) `@rpath/libgdal.N.dylib`, so that external plugins can load it.
libferry writes `@loader_path/...` by default. Use this instead:

```toml
[layout]
macho_identity_style = "rpath"
```

It applies to every file, not only `libgdal`. gdal.netcore's `verify` and `smoke`
pass with it on both macOS targets.

## Windows

- All PE files must share one folder. Stage tools together with the DLLs, then
  move the tool programs to the tools folder yourself. A moved tool finds the
  DLLs only if their folder is on `PATH`, as gdal.netcore arranges today.
- gdal.netcore always ships a fixed list of 11 Visual C++ runtime DLLs,
  including `vcomp140.dll`. libferry copies only what is imported, so any DLL
  that must always ship has to be listed as a seed.
- Give the redistributable folder with `--redist-root` (or `redist_roots`).

```sh
libferry plan --target win-x64 --preset nuget \
  --seed "$BUILD/gdal.dll" --seed "$BUILD/gdal_wrap.dll" \
  --seed "$VC_REDIST/vcomp140.dll" \
  --search-root "$BUILD" --redist-root "$VC_REDIST" \
  --rename suffix --suffix=-maxrev \
  --output "$WORK/win" --plan-file "$WORK/win.json"
libferry apply --plan-file "$WORK/win.json"
libferry check --target win-x64 --preset nuget --output "$WORK/win"
```

Add the other wrappers, runtime DLLs and tools as further `--seed` flags, and
`proj.db` as an extra.

## Trying check on a published package

Point `check` at a package's native folder and declare its data files as extras.
The source path of an extra is not read by `check`, but must be given. In
`published.toml`:

```toml
schema_version = 1
[[extras]]
source = "unused"
kind = "data"
destination = "maxrev.gdal.core.libshared"
```

```sh
libferry check --target linux-arm64 --config published.toml --output "$NATIVE"
```

Results for the `3.13.3.580` packages in a local NuGet cache (not the `.700`
release described above):

- **Linux (x64 and arm64):** the check passes.
- **macOS (arm64):** the check fails. Libraries carry the search path
  `@loader_path/` with a trailing slash, which `check` rejects as unsafe. The
  package's `libgdal.39.dylib` also has the install ID
  `@loader_path/libgdal.39.3.13.3.dylib`, which does not match its file name.
  A libferry-built bundle does not depend on how the published files look, but
  `check` cannot yet be used to accept this package.
- **Windows:** the check fails only because `vcomp140.dll` is missing from that
  package.

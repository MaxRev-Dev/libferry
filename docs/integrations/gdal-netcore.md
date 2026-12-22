# gdal.netcore mapping

> **Draft.** The side-by-side trial passed. No integration has shipped, and
> nothing here has been accepted by gdal.netcore.

## Trial status (2026-12-22)

The input was fresh GDAL 3.13.4 build output, taken before gdal.netcore's own
rename step, with the suffix `-maxrev`. `plan`, `apply` and `check` pass on the
five targets below.

| Target | Result |
|---|---|
| `linux-x64`, `linux-arm64` | gdal.netcore's `verify` and `smoke` scripts pass. Names, dependencies, version requirements and symbols equal its own output in all 108 files |
| `osx-x64`, `osx-arm64` | `verify` and `smoke` pass, and the symbol tables are unchanged |
| `win-x64` | All 83 DLLs and 29 tools are byte-identical to gdal.netcore's packages, which passed their tests on Windows |

The `linux-x64` and `osx-x64` scripts ran emulated on an Apple Silicon Mac, not on
x64 machines. The Arm targets ran natively.

On Linux, `plan` warns about an empty search path entry in the four `*_wrap.so`
files. This is expected: their build leaves a trailing colon, which `apply`
removes.

`libferry check` now warns about an old, unrenamed copy of a library left beside
the renamed one, if it gets the rename settings. The trial did not cover this.
gdal.netcore should keep its own `verify` step until it has tried it. It is a
warning, so `check` still exits with 0.

This page describes how libferry would take over the copy, rename and verify
steps of [gdal.netcore](https://github.com/MaxRev-Dev/gdal.netcore). It is based
on gdal.netcore main `04e435b` and release `v3.13.4.700`.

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

`libmariadb.so.3` and `libgomp.so.1` come from the build image, not from these
folders, so `plan` stops with "required dependency not found". Put links to just
these two files in a folder and add it as the last search root. Do not add the
whole system library folder.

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
  `$ORIGIN` for a flat folder, and also for tools unless you set
  `omit_executable_search_path`. The path itself is not configurable. The
  .NET layouts tried on `linux-arm64` did not need the second entry.
- **Tools in their own folder.** The tools then get a RUNPATH that leads to the
  library folder, such as `$ORIGIN/../../runtimes/<rid>/native`. In a package that
  copies the tools into the application folder, it would point outside the
  application. Set `omit_executable_search_path = true` in the config file, so that
  tools have no RUNPATH, and set `LD_LIBRARY_PATH` when starting them. See
  [programs without a search path](../cli.md#programs-without-a-search-path).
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
libferry check --target win-x64 --preset nuget --suffix=-maxrev \
  --output "$WORK/win"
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
- **macOS (arm64):** the check fails. The package's `libgdal.39.dylib` has the
  install ID `@loader_path/libgdal.39.3.13.3.dylib`, which does not match its file
  name.
- **Windows:** the check fails only because `vcomp140.dll` is missing from that
  package.

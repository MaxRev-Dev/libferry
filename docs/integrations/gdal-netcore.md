# Example: gdal.netcore

[gdal.netcore](https://github.com/MaxRev-Dev/gdal.netcore) publishes GDAL, a
geodata library with many native dependencies, as .NET packages. It uses libferry
to collect, rename and check the native files of its `linux-x64`, `linux-arm64`,
`osx-x64`, `osx-arm64` and `win-x64` packages.

One script,
[`shared/scripts/libferry.py`](https://github.com/MaxRev-Dev/gdal.netcore/blob/main/shared/scripts/libferry.py),
does this on every platform. It downloads a pinned libferry release, checks its
SHA-256, writes a config file and runs `plan`, `apply` and `check`. This page
explains the choices behind that config, for projects with a similar layout.

## Config

This is the Linux version, with placeholder paths, fewer seeds and fewer search
folders. It also sets `omit_executable_search_path`, which gdal.netcore does not use
yet; see [below](#tools-without-a-search-path).

```toml
schema_version = 1
target = "linux-x64"
output = "/work/bundle"
search_roots = ["/build/gdal/lib", "/build/proj/lib", "/build/vcpkg/lib", "/build/image-libs"]
omit_executable_search_path = true

[layout]
library_dir = "runtimes/linux-x64/native"
executable_dir = "tools/linux-x64"
macho_identity_style = "rpath"

[rename]
mode = "suffix"
suffix = "-maxrev"
keep = ["libgomp.so.*"]

[policy]
glibc_floor = "2.35"

[[seeds]]
path = "/build/gdal/lib/libgdal.so.39"
[[seeds]]
path = "/build/gdal/swig/csharp/libgdal_wrap.so"
[[seeds]]
path = "/build/gdal/bin/gdalinfo"
```

```sh
libferry plan --config gdal.toml --plan-file plan.json
libferry apply --plan-file plan.json
libferry check --config gdal.toml
```

## Choices

- **Seeds** are `libgdal`, the C# wrappers and the command-line tools. Seeds keep
  their names, so .NET and external GDAL plugins still find them. Every other
  library gets the suffix `-maxrev`, so that it does not clash with a copy that
  the application has already loaded.
- **`libgomp` keeps its name** on Linux, through `keep`.
- **Libraries from the build machine** are listed by name. `libgomp` and
  `libmariadb` come from the Linux build image. The build copies just these two
  into a folder of their own and adds it as the last search root. With the whole
  system library folder as a search root, any library missing from the build would
  be taken from there without notice.
- **`macho_identity_style = "rpath"`** gives `libgdal` the install ID
  `@rpath/libgdal.N.dylib` on macOS, which external plugins load. It has no effect
  on other targets.
- **Scripts among the tools**, such as `gdal-config`, are not native files. They
  are added as data [extras](../configuration.md#extra-files).

## Tools without a search path

The .NET build copies the tools into the application folder. A search path such as
`$ORIGIN/../../runtimes/linux-x64/native` would then lead outside the application,
where someone else could plant a library. The tools therefore ship without one,
and gdal.netcore sets the library path when it starts them.

gdal.netcore pins libferry v0.1.0, so its script removes the path itself after
`check`. From v0.3.0, `omit_executable_search_path = true` does this instead. See
[programs without a search path](../cli.md#programs-without-a-search-path).

## Windows

- All PE files must share one folder, so the three layout folders are the same.
  The script moves the tools to their own folder after `check`. A moved tool finds
  the DLLs only if their folder is on `PATH`.
- libferry copies only what is imported. gdal.netcore ships the whole Visual C++
  runtime, so it lists each of those DLLs as a seed.

## Checks that stay in gdal.netcore

`libferry check` looks at files without running them. On Linux and macOS,
gdal.netcore also runs its own `verify` step, which looks for leftover original
names, and a `smoke` step, which loads the result and runs two of the tools. Its
package tests then run on every platform.

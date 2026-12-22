# Configuration files and presets

Settings come from three places. Later ones win:

1. The preset (`--preset`, default `flat`).
2. The config file (`--config`).
3. Command-line flags.

Single values and lists replace earlier ones. Tables (`policy`, `rename`,
`layout`) merge field by field. The file format is TOML, schema version 1.
Unknown fields are errors. Relative paths are relative to the file that contains
them. There are no variables or templates, and no environment lookup.

## Fields

| Field | Meaning |
|---|---|
| `schema_version` | Required, must be `1` |
| `target` | Target RID (required here or as a flag) |
| `output` | Output folder (required here or as a flag) |
| `seeds` | List of tables: `path`, optional `role` (`library`, `executable`, `plugin`) and optional `destination` inside the bundle |
| `search_roots`, `redist_roots` | Ordered lists of folders with target libraries and Visual C++ redistributables |
| `path_mappings` | List of tables: `target_prefix` (absolute path as written in the binaries) and `host_root` (folder on this machine) |
| `executable_context` | The program that `@executable_path` refers to (macOS) |
| `allow_pe_signature_loss` | Default `false`. Allow removing Authenticode signatures |
| `allow_macho_signature_loss` | Default `false`. Allow replacing real macOS signatures |
| `omit_executable_search_path` | Default `false`. Leave programs [without a library search path](cli.md#programs-without-a-search-path). Use the same value for `plan` and `check` |
| `extras` | List of tables: `source`, `kind` (`data` or `plugin`), `destination` |

### `[policy]`

A policy says which libraries belong to the operating system and are therefore
not copied. See [policies](policies.md).

| Field | Meaning |
|---|---|
| `ids` | `linux-gnu`, `appimage-overlay`, `macos` or `windows`, matching the target. The `windows` rules differ between x64 and Arm64 |
| `include` | File name patterns to bundle even if a soft rule excludes them |
| `exclude` | File name patterns to treat as system libraries |
| `glibc_floor` | Highest glibc version the bundle may require, default `"2.35"` |

Core rules, such as for glibc and Windows API sets, cannot be overridden.

### `[rename]`

| Field | Meaning |
|---|---|
| `mode` | `none`, `suffix` or `hash` |
| `suffix` | Needed for `suffix` mode, for example `"-vendor"`. Set `mode` with it |
| `keep` | File name patterns not to rename |

### `[layout]`

| Field | Meaning |
|---|---|
| `library_dir`, `executable_dir`, `plugin_dir`, `data_dir` | Folders inside the bundle. `.` is the top. On Windows the first three must be equal |
| `macho_identity_style` | `loader_relative` (default in most presets, uses `@loader_path`) or `rpath` (uses `@rpath`) |

## Extra files

Extras are files that no binary refers to. A `data` extra is copied unchanged.
It may be a non-empty folder, which is copied with its hidden files. Symbolic
links are rejected. A `plugin` extra must be a native library file; its own
dependencies are bundled too.

`destination` is relative to the top of the bundle, not to the preset's data or
plugin folder. For example, `extras.toml`:

```toml
schema_version = 1
[[extras]]
source = "/absolute/sdk/resources/data.db"
kind = "data"
destination = "runtimes/linux-arm64/native/resources/data.db"
```

Pass the same extras to `check`, or it reports the files as unexpected. `source`
is required there too, but `check` does not read it:

```sh
libferry plan --target linux-arm64 --preset nuget --config "$WORK/extras.toml" \
  --seed "$SDK/libfoo.so.1" --search-root "$SDK" \
  --rename suffix --suffix=-vendor --keep 'libgomp.so.*' \
  --output "$WORK/nuget" --plan-file "$WORK/nuget.json"
libferry apply --plan-file "$WORK/nuget.json"
mv "$WORK/nuget" "$WORK/nuget-moved"
libferry check --target linux-arm64 --preset nuget --config "$WORK/extras.toml" \
  --suffix=-vendor --keep 'libgomp.so.*' --output "$WORK/nuget-moved"
```

## Presets

The built-in presets are listed in the
[README](../README.md#targets-and-presets). Use the same preset for `plan` and
`check`. The `jni` preset suits the native folder of a jar, `macos-app` the
`Contents` folder of an app, and `appdir` an AppImage source folder. Add files
such as `Info.plist` or `AppRun` as extras. You build the archive yourself.

A custom preset is a file in a different shape from a config file: its `layout`
and `policy` tables are written per target, and it must give all four layout
folders. Save this as `custom.toml` and pass `--preset "$WORK/custom.toml"`:

```toml
schema_version = 1
[rename]
mode = "hash"
[targets.linux-arm64.layout]
library_dir = "package/lib"
executable_dir = "package/bin"
plugin_dir = "package/plugins"
data_dir = "package/share"
[targets.linux-arm64.policy]
ids = ["linux-gnu"]
```

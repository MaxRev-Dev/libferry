# Command line

`libferry` has three commands. Run `libferry <command> --help` for the built-in
help. To build it, see [contributing](../CONTRIBUTING.md#build). For a first
run, see the [30-second example](../README.md#30-second-example).

A seed is a file you want in the bundle (a library, program or plugin). A search
root is a folder of libraries built for the target. The closure is the seeds plus
every library they need, directly or indirectly, except system libraries.

## plan

Finds the closure and saves a JSON plan. It does not create the bundle.

```sh
libferry plan --target RID --seed FILE --search-root DIR \
  --output NEW_DIR --plan-file NEW_FILE
```

## apply

Builds the bundle from a saved plan. It takes no overrides.

```sh
libferry apply --plan-file FILE
```

## check

Inspects an existing bundle. It needs neither the plan nor the original search
roots, and changes nothing.

```sh
libferry check --target RID --output DIR
```

If the bundle was planned with `--rename`, `--suffix` or `--keep`, pass the same
flags or config file, so that `check` knows which names were changed. It does not
guess them. `check` in v0.1.0 does not have these flags.

Two of its warnings are about file names. Warnings do not change the exit code:

- **`unrenamed copy left beside NAME`**: a library sits next to its renamed copy,
  for example `libb.so.1` next to `libb-vendor.so.1`. It is often left from an
  older build.
- **`more than one version of a library`**: for example `libb.so.1` and
  `libb.so.2`. This is for Linux and macOS, and `plan` prints it too.

[Limits](limits.md#all-targets) lists what these warnings miss.

## Flags

| Flag | Commands | Meaning |
|---|---|---|
| `--target RID` | plan, check | `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`, `win-x64` or `win-arm64`. Required here or in the config file |
| `--output DIR` | plan, check | Bundle folder: new for plan, existing for check. Required here or in the config file |
| `--preset NAME_OR_PATH` | plan, check | `flat` (default), `nuget`, `jni`, `macos-app`, `appdir`, or a preset file |
| `--config FILE` | plan, check | [Config file](configuration.md) |
| `--seed FILE` | plan | Seed file. Repeatable |
| `--search-root DIR` | plan | Search folder, tried in order. Repeatable |
| `--redist-root DIR` | plan | Folder with Visual C++ redistributable DLLs. Repeatable |
| `--rename MODE` | plan, check | `none`, `suffix` or `hash` |
| `--suffix TEXT` | plan, check | Suffix starting with a hyphen, such as `-vendor`. Implies `--rename suffix`. Write `--suffix=-vendor` |
| `--keep GLOB` | plan, check | File names not to rename (`*` and `?` wildcards). Repeatable |
| `--allow-pe-signature-loss` | plan | Allow removing Authenticode signatures from Windows files that must be edited |
| `--allow-macho-signature-loss` | plan | Allow replacing a real macOS signature or entitlements with an ad-hoc signature |
| `--plan-file FILE` | plan, apply | Plan file: new for plan, existing for apply |
| `--json` | check | Print the findings as JSON |

Flags override the config file, which overrides the preset. A repeated flag such
as `--seed` replaces the whole list from the config file.

Exit codes: 0 success, 1 the operation or check failed, 2 invalid arguments or
configuration.

## Paths and safety

- The output folder and the plan file must not exist yet, but their parent
  folders must. Neither may overlap a source folder or search root.
- The plan records absolute paths and a SHA-256 of every source file. Apply it on
  the same file system. It refuses to run if a source has changed, and does not
  search again.
- Apply works in a temporary folder next to the output, verifies the result and
  then renames it into place.
- The same inputs and settings produce the same plan.

## Renaming

Suffix mode adds the text before the version or extension, for example
`libb-vendor.so.1`. Hash mode adds a hyphen and the first 16 hex characters of
the SHA-256 of the original file.

These are never renamed: seeds, plugin extras, programs, names matching
`--keep`, Visual C++ runtime DLLs and signed Windows files. The default is no
renaming, except with the `jni` preset.

## Another target

This works on any supported system. `SDK` is a folder of Windows DLLs you trust,
and `VC_REDIST` a folder of x64 Visual C++ redistributable DLLs. For `win-arm64`,
use Arm64 files in both.

```sh
libferry plan --target win-x64 --seed "$SDK/foo.dll" \
  --search-root "$SDK" --redist-root "$VC_REDIST" \
  --rename suffix --suffix=-vendor --output "$WORK/win" \
  --plan-file "$WORK/win.json"
libferry apply --plan-file "$WORK/win.json"
libferry check --target win-x64 --suffix=-vendor --output "$WORK/win"
```

For extra data files and plugins, see
[configuration](configuration.md#extra-files).

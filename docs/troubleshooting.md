# Troubleshooting

Messages name the target, the file and the dependency where they can. Find the
main part of the message below.

## When planning

| Message | What to do |
|---|---|
| `required dependency not found` | Add the folder that holds the library with `--search-root`. For an absolute path stored in the binary, use [`path_mappings`](configuration.md) |
| `format, architecture or ABI incompatible with target` | The file was built for another system or processor. Check `--target` and the search roots |
| `conflicting resolutions of NAME` | Two different files with that name were found. Keep only one of them in the search roots |
| `local copy ... excluded by soft system policy` (warning) | libferry leaves this library to the system. To bundle your copy, add its name to [`policy.include`](configuration.md#policy) |
| `exceeds glibc floor` | The file needs a newer glibc than the bundle promises. Build it on an older Linux, or raise [`glibc_floor`](configuration.md#policy) |
| `PE signature-loss consent required` | A signed Windows file must be edited, which removes its signature. Accept that with `--allow-pe-signature-loss`, or avoid renaming |
| `Mach-O signature-loss consent required` | A signed macOS file must be edited. Accept an ad-hoc signature with `--allow-macho-signature-loss` |
| `@executable_path requires an explicit executable context` | Name the program that will load the library with [`executable_context`](configuration.md) |

## When applying

| Message | What to do |
|---|---|
| `output already exists` | libferry never overwrites. Choose a new folder, or remove the old one and apply again |
| `stale source` | A source file moved or changed after planning. Run `plan` again |
| `policy data changed` | The plan was made by a libferry version with other system library lists. Run `plan` again |
| `invalid PT_LOAD layout` | The new names do not fit safely in this Linux file. Use a shorter suffix |
| `insufficient Mach-O header padding` | Link the library again with `-Wl,-headerpad,0x1000` |

## The check passes, but the program does not start

`check` reads files and does not run them. Look for these causes:

- **A library loaded by name at run time.** libferry cannot see it. Add it as a
  seed or a [plugin](configuration.md#extra-files).
- **A library left to the system** that the other machine does not have. `plan.json`
  lists each one with the rule that matched.
- **Missing data files.** Add them as [extra files](configuration.md#extra-files).

The system can show what it tries to load: `LD_DEBUG=libs ./program` on Linux,
`DYLD_PRINT_LIBRARIES=1 ./program` on macOS.

See also the [limits](limits.md) of each target.

# Troubleshooting

Messages name the target, the file and the dependency where they can. Find the
main part of the message below.

## When planning

| Message | What to do |
|---|---|
| `required dependency not found` | Add the folder that holds the library with `--search-root`. For an absolute path stored in the binary, use [`path_mappings`](configuration.md) |
| `ELF format, architecture or ABI incompatible with target`, `incompatible PE architecture or format`, `Mach-O architecture mismatch` | The file was built for another system or processor. Check `--target` and the search roots |
| `conflicting resolutions of NAME` | Two different files with that name were found, and the message shows both paths. Remove the extra copy, or change the search roots or `path_mappings` that lead to it |
| `local copy ... excluded by soft system policy` (warning) | libferry leaves this library to the system. To bundle your copy, add its name to [`policy.include`](configuration.md#policy) in a config file, and pass that file to both `plan` and `check` |
| `exceeds glibc floor` | The file needs a newer glibc than the bundle promises. Build it on an older Linux, or raise [`glibc_floor`](configuration.md#policy) in a config file and pass that file to both `plan` and `check`. Raising it does not help with `GLIBC_PRIVATE` or a version that does not exist for the target |
| `PE signature-loss consent required` | A signed Windows file must be edited, which removes its signature. Accept that with `--allow-pe-signature-loss`, or avoid renaming |
| `editing ARM64X PE images is unsupported` | The file, often a Microsoft runtime DLL, also holds code for x64 programs and can only be copied unchanged. Keep its name and the names of its dependencies with `--keep` |
| `ARM64EC PE images are unsupported` | The file holds Arm64 code for use in x64 programs. Use a plain x64 or Arm64 build of it |
| `editing PE images with an unreadable load configuration is unsupported` | libferry can copy this Windows file but not edit it. Keep its name and the names of its dependencies with `--keep` |
| `Mach-O signature-loss consent required` | A signed macOS file must be edited. Accept an ad-hoc signature with `--allow-macho-signature-loss` |
| `@executable_path requires an explicit executable context` | Name the program that will load the library with [`executable_context`](configuration.md) |
| `omit_executable_search_path requires the libraries of a program in library_dir` | A program without a search path needs a library that a seed or plugin entry puts in another folder. Remove that `destination`, or plan without the option |
| `program refers to a library through a parent folder` | Set [`macho_identity_style = "rpath"`](configuration.md#layout) and plan again. `check` gives the same message. If the library is in `policy.exclude`, libferry does not change the reference, so link the program with another path |

## When applying

| Message | What to do |
|---|---|
| `output already exists` | libferry never overwrites. Remove the old folder and apply again, or run `plan` again with a new `--output` and `--plan-file`. `plan` gives the same message |
| `stale source` | A source file moved or changed after planning. Run `plan` again |
| `policy data changed` | The plan was made by a libferry version with other system library lists. Run `plan` again |
| `invalid PT_LOAD layout` | The new search path or library names do not fit safely in this Linux program. Link it as PIE, or with a long placeholder path; see [limits](limits.md#linux-elf). A shorter suffix helps only if longer library names are the cause |
| `insufficient Mach-O header padding` | Link the library again with `-Wl,-headerpad,0x1000` |

## When checking

| Message | What to do |
|---|---|
| `unrenamed copy left beside NAME` (warning) | The bundle also holds the renamed library. Remove the old copy and run `check` again. If the file belongs there, for example because it is a seed, pass its name with `--keep` |
| `more than one version of a library` (warning) | A program may load both and crash or misbehave. If only one is needed, remove the other from the search roots or rebuild the library that asks for it, then run `plan` again. If both are needed, test that they work together. `plan` gives the same message |
| `bundled ELF dependency requires origin-relative RUNPATH`, `Mach-O @rpath dependency requires relative LC_RPATH` | The file cannot find its libraries. If it is a program planned with [`--omit-executable-search-path`](cli.md#programs-without-a-search-path), pass the same flag or config file to `check` |
| `executable has a library search path, but omit_executable_search_path is set` | The program was not planned with this option. Run `plan` again with it |

## The check passes, but the program does not start

`check` reads files and does not run them. Look for these causes:

- **A library loaded by name at run time.** libferry cannot see it. Add it as a
  seed or a [plugin](configuration.md#extra-files).
- **A library left to the system** that the other machine does not have. `plan.json`
  lists each one with the rule that matched.
- **A program planned without a search path.** Whoever starts it must
  [supply the library folder](cli.md#programs-without-a-search-path).
- **Missing data files.** Add them as [extra files](configuration.md#extra-files).

The system can show what it tries to load: `LD_DEBUG=libs ./program` on Linux,
`DYLD_PRINT_LIBRARIES=1 ./program` on macOS.

See also the [limits](limits.md) of each target.

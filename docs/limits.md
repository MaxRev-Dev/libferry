# Limits

## All targets

- Only ELF (Linux), PE (Windows) and Mach-O (macOS) files are processed.
- Names that a program builds at run time cannot be discovered. List those
  libraries as seeds or plugin extras.
- `check` reads files. It does not prove that the bundle loads or runs; test
  that separately with binaries you trust.
- `check` reports an unrenamed copy only if the renamed library is in the same
  folder. An unrenamed library on its own is not reported, because it may be a
  seed. Files renamed with another suffix are not recognized. In hash mode, any
  16 hex characters in the right place count as a hash, because `check` does not
  have the original file to compare.
- Two versions of a library are found by file name: the numbers after `.so` on
  Linux and before `.dylib` on macOS. A shorter version beside a longer one, such
  as 1 and 1.2, is taken for the same version. Numbers elsewhere in the name, as in
  `libfoo-3.3.so`, are not compared. Windows names have no fixed place for a
  version, so Windows DLLs are not compared.
- To compare the versions of renamed files, `check` needs the rename settings too.
  Without them, `libfoo-HASH1.so.1` and `libfoo-HASH2.so.2` look like different
  libraries.
- Name clashes are judged by the target's rules: Windows and macOS names ignore
  case, Linux names do not. The file system you build on must be able to hold the
  names.
- Publishing the bundle never replaces an existing folder on Linux and macOS. On
  Windows the check and the rename are two steps, so do not create the same
  output from two processes at once.
- libferry turns off LIEF's own logging. Problems are reported through libferry
  diagnostics, and every edited file is read again to verify it.
- libferry does not build `.nupkg`, `.jar` or AppImage files.

## Linux (ELF)

- glibc only, with a default minimum of 2.35. Host libraries are not consulted.
- Build-time paths are resolved through `path_mappings`. `$ORIGIN` is understood;
  values for `$LIB` and `$PLATFORM` are not guessed. As in glibc, `$ORIGIN` is the
  real folder of a program, but the folder of the symlink for a library that was
  found through one.
- An empty entry in a stored search path, often left by a trailing colon, means
  the current directory. `plan` ignores it with a warning, and `apply` removes it.
- When programs and libraries are in different folders, a program gets a search path
  such as `$ORIGIN/../lib`. Keep the bundle's folders together. If you copy the
  program elsewhere on its own, the path can point outside your application, and the
  program may load a library that someone else put there. If you must move it, use
  [`--omit-executable-search-path`](cli.md#programs-without-a-search-path) and provide
  the libraries another way.
- `apply` can refuse to edit a program with `invalid PT_LOAD layout`. This was seen
  with `linux-arm64` programs linked by LLD (also used by Zig) as non-PIE, that is,
  for a fixed address, with its default 64 KB alignment. If the new search path does
  not fit in the space of the old one, or there was none, the edit adds parts
  aligned to only 4 KB. Such a file would not load on systems with 64 KB memory
  pages, so libferry does not write the bundle. Much longer library names can have
  the same effect. Link the program in one of these ways instead:
  - as PIE (`-pie`);
  - with `-Wl,-z,max-page-size=4096`, if it never runs on systems with larger pages;
  - with a long placeholder path, such as `-Wl,-rpath,/` followed by 200 letters.
- ELF files with more than one `RUNPATH` entry, or more than one `RPATH` entry, are
  refused by `plan`, also with `--omit-executable-search-path`. One entry with several
  paths separated by colons is fine.
- Requiring newer GLIBCXX or CXXABI versions than the policy expects produces a
  warning. Compatibility of GCC and other runtimes is your responsibility. See
  [policies](policies.md).

## Windows (PE)

- All native files share one folder.
- Visual C++ runtime DLLs come from folders you name. Only imported DLLs are
  copied.
- Forwarded exports count as required dependencies. Put the target DLL in a
  search root.
- Longer names are written into a new read-only `.dllname` section or unused
  space; rebuilding the file with LIEF is the last resort. Long delay imports and
  forwarders cannot use a rebuild.
- `win-arm64` is tested on Windows ARM with small sample DLLs and the Microsoft
  runtime, not with a large library set.
- Some Windows ARM files also hold code for x64 programs. ARM64X files, such as
  Microsoft's Arm64 Visual C++ runtime, are copied unchanged into `win-arm64`
  bundles. `plan` refuses to edit them, so keep their names and the names of
  their dependencies with `--keep`. Only the dependencies that an Arm64 program
  sees are followed. ARM64EC files are refused.
- Editing is not supported for bound import tables, old-style delay imports,
  managed (.NET) files, imports by path, non-ASCII names or an unreadable load
  configuration (a table of loader settings).
- Editing a signed file needs `--allow-pe-signature-loss`. Unchanged signed files
  are copied byte for byte. There is no re-signing.

## macOS (Mach-O)

- A file with several architectures (a "fat" file) is reduced to the target's.
- `@executable_path` from a library seed needs `executable_context`. Absolute
  build paths need `path_mappings`.
- `@loader_path` and `@executable_path` mean the folder of the real file, after
  following symlinks, as in macOS itself.
- References use `@loader_path` by default, or `@rpath` with
  `macho_identity_style = "rpath"`.
- A program copied away from its libraries has the same problem as
  [on Linux](#linux-elf). `--omit-executable-search-path` removes every `LC_RPATH`
  from programs. Fixed references through a parent folder, such as
  `@loader_path/../lib/NAME`, have the same effect, so `plan` and `check` refuse
  them. With `macho_identity_style = "rpath"` the program has `@rpath/NAME`
  references instead. It cannot resolve these itself, so whoever starts it must
  [supply the folder](cli.md#programs-without-a-search-path).
- Missing weak (optional) imports produce warnings.
- Edits need free space in the file header. Link with
  `-Wl,-headerpad,0x1000` if necessary.
- Changed, unsigned or wrongly signed files get an ad-hoc signature (one with no
  developer identity). libferry does this itself, on any system. Replacing a real
  signature or entitlements needs `--allow-macho-signature-loss`.
- Signature checks do not cover Developer ID trust, notarization or sealing of a
  whole `.app`.

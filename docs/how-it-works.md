# How it works

The pictures below follow the small library from the
[30-second example](../README.md#30-second-example): `liba.so` needs `libb.so.1`,
which needs `libc-fixture.so.1`.

## From files to bundle

```mermaid
flowchart LR
  inputs["Seeds and<br>search roots"] --> plan(["libferry plan"])
  plan --> json[/"plan.json"/]
  json --> apply(["libferry apply"])
  inputs -. "read again and<br>compared by SHA-256" .-> apply
  apply --> bundle[("Bundle folder")]
  bundle --> check(["libferry check"])
  check --> ok["Passed, or a list<br>of problems"]
```

- `plan` only reads. You can review `plan.json` before anything is built.
- `apply` does exactly what the plan says. It works in a temporary folder and
  moves the result into place only after verifying it.
- `check` needs neither the plan nor the source files. Give it the finished folder
  and the same target, preset, config file and rename flags, even after moving the
  bundle or on another machine.

## Which libraries are bundled

libferry asks two questions about every library that a file needs, then repeats
them for each library it bundles.

```mermaid
flowchart LR
  need["A file needs<br>a library"] --> system{{"System<br>library?"}}
  system -- yes --> leave["Leave it to<br>the system"]
  system -- no --> found{{"On the<br>search path?"}}
  found -- yes --> bundle["Bundle it"]
  found -- no --> stop["Stop with<br>an error"]
```

The first rule that matches decides whether it is a system library:

1. It is always part of the system, such as glibc itself: **yes**.
2. You listed it in `policy.include`: **no**.
3. You listed it in `policy.exclude`: **yes**.
4. It is usually part of the system, such as `libstdc++` on Linux: **yes**.
5. Anything else: **no**.

A missing library that macOS marks as optional (a weak import) gives a warning
instead of an error.

If a "usually part of the system" library also exists in a search root, `plan`
warns you that the local copy is not used. The lists come from the
[system library policies](policies.md), and you can change them in the
[configuration](configuration.md#policy).

The search path depends on the target. The first match wins, and libraries
installed on your own machine are never used unless you name their folder.

| Target | Searched in this order |
|---|---|
| Linux | The search paths stored in the binaries (`RUNPATH`, or `RPATH` without it), then your search roots |
| macOS, `@rpath` names | The `rpath` entries stored in the binaries, then your search roots |
| macOS, other names | Only the path stored in the binary, after `path_mappings` |
| Windows | The folder of the DLL or program, your search roots, then your redist roots. For Visual C++ runtime DLLs, redist roots come first |

## What renaming changes

With `--suffix=-vendor`, the libraries get new names and every reference to them
is updated. The seed keeps its name, because your program loads it by that name.

```mermaid
flowchart LR
  subgraph before["Before"]
    direction TB
    a1["liba.so"] -- needs --> b1["libb.so.1"] -- needs --> c1["libc-fixture.so.1"]
  end
  subgraph after["After"]
    direction TB
    a2["liba.so"] -- needs --> b2["libb-vendor.so.1"] -- needs --> c2["libc-fixture-vendor.so.1"]
  end
  before --> after
```

This avoids a clash when the host process has already loaded another
`libb.so.1`. In the plan, the change to `libb.so.1` looks like this (shortened):

```json
{
  "destination": "libb-vendor.so.1",
  "edits": {
    "imports": [
      { "old_name": "libc-fixture.so.1", "new_name": "libc-fixture-vendor.so.1" }
    ],
    "self_identity": "libb-vendor.so.1",
    "lookup_paths": ["$ORIGIN"]
  }
}
```

`$ORIGIN` means "the folder this file is in", which is why the bundle keeps
working after you move it. macOS uses `@loader_path` for the same purpose.
Windows needs no path, because all native files share one folder.

## Where files go

The same small program and its libraries, under four presets:

```text
nuget                               jni
└── runtimes/linux-arm64/native     └── natives/linux-arm64
    ├── fixture                         ├── fixture
    ├── liba.so                         ├── liba-5af56d7c87074909.so
    ├── libb.so.1                       ├── libb-ce5e873f329bf238.so.1
    └── libc-fixture.so.1               └── libc-fixture-45b29f54cd16054e.so.1

appdir                              macos-app (osx-arm64)
└── usr                             └── Contents
    ├── bin                             ├── MacOS
    │   └── fixture                     │   └── fixture
    └── lib                             └── Frameworks
        ├── liba.so                         ├── liba.dylib
        ├── libb.so.1                       ├── libb.1.dylib
        └── libc-fixture.so.1               └── libc-fixture.1.dylib
```

The fifth preset, `flat`, puts everything at the top. `jni` renames by hash
unless you choose otherwise. Here the seed is the program `fixture`, so `liba.so`
is renamed too.

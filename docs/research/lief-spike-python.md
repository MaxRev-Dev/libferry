# LIEF spike: can LIEF replace patchelf / install_name_tool / PeImportRenamer?

LIEF: **1.0.0-d05b3499b** (pip, Python 3.12 venv at `lief-spike/venv`, run with `-I`). Host: arm64 macOS.
Inputs: runtimes 3.13.3.580 (win-x64, linux-x64, osx-arm64) copied to `work/{win,linux,mac}`.
Scripts: `scripts/t1_elf.py`, `scripts/t2_macho.py`, `scripts/load.py`, `scripts/t3_pe.py`, `scripts/t3b_pe_signed.py` (all under `lief-spike/`).

Note: the shipped binaries in these packages carry upstream names (no `*-maxrev` names present), so I renamed real deps instead: ELF `libgeos_c.so.1`, Mach-O `libjson-c.5.5.0.dylib`, PE `geos_c.dll`.
No `lief-patchelf` CLI: wheel RECORD has 0 patchelf entries and `venv/bin` has no lief script. Only `llvm-objdump` (Xcode toolchain) was available; no `llvm-readelf`/`llvm-readobj`.

## Results

| # | Test | LIEF API | Result |
|---|------|----------|--------|
| 1a | ELF rename DT_NEEDED (same-len and 57-char name) in libgdal.so.39 | `lief.ELF.parse`, iterate `b.dynamic_entries`, `e.tag==TAG.NEEDED`, `e.name=...`, `b.write(p)` | PASS. llvm-objdump -p shows new NEEDED. 47 NEEDED preserved |
| 1b | ELF SONAME of dep (short and long) | `DynamicEntry.TAG.SONAME`, `e.name=` | PASS (objdump confirms) |
| 1c | RUNPATH to `$ORIGIN` | `DynamicEntryRunPath.runpath = "$ORIGIN"` | PASS, but API trap: the getter is `.paths` (list); `.runpath = [..]` raises `TypeError: incompatible function arguments (arg: str)`. Pass a str |
| 1 | size / layout | | file size identical (49083192 -> 49083192) even for long name; sections 32 -> 32, segments 12 -> 12, none added. `.dynamic` shrank 1232 -> 1152 bytes (RUNPATH now one path). ~4.9M bytes differ in the file (LIEF re-emits large regions), so output is not a minimal patch. Not load-tested (Linux, no runner) |
| 2 | Mach-O: rename dep LC_ID_DYLIB + LC_LOAD_DYLIB in libgdal (x2 files), file renamed on disk, short and 79-char name | `lief.MachO.parse(p)` (returns a Binary directly here; `.at(0)` only for fat), `b.commands` ID_DYLIB `c.name=`, `b.libraries[i].name=`, `b.remove_signature()`, `b.write()` | PASS. `codesign --force --sign -` then `codesign -v` OK on all; `otool -L` shows the new `@loader_path/` names; libgdal has 0 LC_RPATH both before/after |
| 2 load | `ctypes.CDLL(libgdal.39.3.13.3.dylib)` + `GDALVersionInfo(b"RELEASE_NAME")` | | original: loaded, `3.13.3`; edited short: loaded, `3.13.3`; edited long: loaded, `3.13.3` |
| 3 | PE: rename `geos_c.dll` import in gdal.dll (same-len `geos_x.dll`, long 46-char) | `lief.PE.parse`, `for i in b.imports: i.name = ...`, `cfg=lief.PE.Builder.config_t(); cfg.imports=True`, `b.write(p,cfg)` | PASS structurally: re-parse shows new name, 59 imports, 2388 imported funcs preserved; `llvm-objdump -p` shows the new `DLL Name`. Not load-tested (macOS host) |
| 3 size | | | 23877632 -> 23989248 (+111,616) for BOTH same-length and long names: LIEF rebuilds the whole import table into a NEW `.idata` section (0x1b400 virtual), sections 6 -> 7, IMPORT_TABLE dir moved 0x15be4ec -> 0x16e1000. Differs from PeImportRenamer (in-place for same-len, only name strings appended for long) |
| 3 sig | Authenticode / checksum | on signed `concrt140.dll` (rebuild only) | `signatures` count 1 -> 0 after write, though CERTIFICATE_TABLE dir entry still points at 303616/20592 (dangling) and checksum stays 0x5b388 (stale). Shipped gdal.dll is unsigned, checksum 0 (so nothing to lose there); PeImportRenamer refuses signed files and recomputes checksum. Also RESOURCE_TABLE size changed 0x4e8 -> 0x4e4 |
| 4 | Timing, parse+write | | ELF libgdal.so.39 (49 MB) 1.1 s; libarrow.so (22.5 MB) 0.57 s; Mach-O libgdal (34 MB, incl. remove_signature) 0.65 s; PE gdal.dll (24 MB) 0.08 s |

## Verdict per format

- **ELF: works with caveat.** NEEDED/SONAME/RUNPATH all editable, long names OK, no section/segment added, file size unchanged. Caveats: RUNPATH setter takes a str; the file is heavily re-emitted (~10% bytes differ) so a real run-time load on Linux (container) should be done before adopting; no lief-patchelf CLI exists in the wheel.
- **Mach-O: works.** The only format load-tested: edited chain (short and long names) loads and answers GDALVersionInfo. Caveat: signature must be removed and files re-signed ad hoc (as today); the write shrinks files by the dropped signature.
- **PE: works with caveat.** Renaming works but LIEF rebuilds the import table into a new `.idata` section (+109 KB) every time, unlike PeImportRenamer's minimal in-place patch. Not load-tested; also it does not preserve Authenticode (drops it, leaves stale cert dir and checksum) and I did not check bound imports or the export-name rename (not tested: delay imports, export directory name).

## Biggest caveat
PE path: LIEF always rebuilds the import table (new `.idata`, moved import directory, resource dir size changed) and cannot be load-tested here, so replacing PeImportRenamer carries real risk unverified on Windows.

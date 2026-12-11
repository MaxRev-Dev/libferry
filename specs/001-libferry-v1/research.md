# Phase 0 Research — libferry v1 (simplified)

Prior [design seed](../../docs/design-seed.md) and research establish the engine.
The maintainer approved the five clarifications with a YAGNI pass; these decisions
replace earlier suggestions for optional signers and build automation.

| Decision | Evidence and rationale | Deferred or risk |
|---|---|---|
| Rust library + thin clap CLI, LIEF Rust 1.x | [Survey](../../docs/research/existing-tools-survey.md), [Rust spike](../../docs/research/lief-spike-rust.md): only evaluated cross-format parse/edit tool for plain folders | LIEF writes return no error, so re-parse and verify |
| PE name-only edits when names fit, new read-only name section or existing zero-filled section padding for longer names, LIEF only as last resort | [Python spike](../../docs/research/lief-spike-python.md), Rust spike: LIEF adds ~111 KB even for same-length names; signed rebuild loses signatures; existing GDAL renamer behavioral reference (corrected during US3, all 59 real outputs byte-identical to C# reference) | Native Windows load remains pending CI; test all edit paths, delay/import export names; signed edits require consent |
| apple-codesign only, select matching input slice | Rust spike performed Linux ad-hoc signing and macOS load; no native signer needed | Fat input selection/x64 edits and header capacity need tests; no universal output/notarization |
| Static target resolvers and data policies | [GDAL pipeline](../../docs/research/gdal-netcore-current-pipeline.md): different per-OS tools, duplicated keep lists, floor 2.35; ELF RUNPATH non-inheritance, Mach-O loader context, flat PE | Explicit roots/mappings, fail unsupported loader semantics rather than emulate runtime code |
| Vendored Linux/PE/macOS/AppDir policy | auditwheel 6.8.2 manylinux_2_35, delvewheel 1.13.4, delocate-style prefixes and reviewed AppImage overlay (see survey) | Implementation verifies sources/revisions/hashes/licensing; no runtime downloads |
| TOML v1 and JSON plan v1 | Human-readable config, reviewable plan/digests; simple preset → config file → CLI values | Literal per-RID layouts; no templating, extra report schema or plan-aware check |
| Rename and presets | GDAL -maxrev, keep wrapper/libgdal/libgomp/VC runtime; JNI hash default while flat/NuGet/.app/AppDir none | Explicit plugins/data, no archives or dynamic load detection |
| CI and release | Rust 1.100.1 available on macOS at /opt/homebrew/opt/rustup/bin; local Linux arm64 Docker available; ordinary lief-build prebuilt download plus CI cache | No custom artifact preparation, host triple manifest or reproducible-build audit |
| Fixtures and GDAL parity | Local NuGet 3.13.3.580 cache contains all five native dirs; GDAL target smoke baseline | One small fixture generator; cache tests skip clearly if absent; read-only comparison script + docs for available build/package dirs, no input pinning |

LIEF statically links its own library but the spike executable used system
runtime libraries. Release builds provide CLI checksums and required notices;
do not claim fully static runtime linkage. Homebrew/Cargo publication automation
is deferred; the library is a normal workspace crate.

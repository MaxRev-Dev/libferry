# Roadmap

This is a direction, not a promise.

## Next

- v0.2.0, which adds `win-arm64`. The first release, v0.1.0, covers the other five
  targets.

## Later

- Adoption by gdal.netcore, one platform at a time, starting with Linux. The
  [side-by-side trial](integrations/gdal-netcore.md) passed on the five targets of
  v0.1.0.
- `check` reporting unrenamed copies left beside renamed libraries, and a warning
  when a bundle holds two versions of one library.
- musl Linux (Alpine), if there is demand.
- Publishing to crates.io once the Rust API has settled.

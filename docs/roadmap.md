# Roadmap

This is a direction, not a promise.

## Next

- A first release, v0.1.0, with prebuilt command-line tools and checksums for
  `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64` and `win-x64`.
- v0.2.0 adds `win-arm64`.

## Later

- Adoption by gdal.netcore, one platform at a time, starting with Linux. The
  [side-by-side trial](integrations/gdal-netcore.md) passed on all five targets.
- `check` reporting unrenamed copies left beside renamed libraries, and a warning
  when a bundle holds two versions of one library.
- musl Linux (Alpine), if there is demand.
- Publishing to crates.io once the Rust API has settled.

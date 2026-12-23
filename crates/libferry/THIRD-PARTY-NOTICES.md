# Third-party notices

libferry is licensed MIT OR Apache-2.0. This crate also contains system library
lists adapted from other projects. They are the TOML files in `data/policies`, and
their licenses are next to them:

| Upstream | License |
|---|---|
| auditwheel 6.8.2 | MIT, `data/policies/AUDITWHEEL-LICENSE` |
| delvewheel 1.13.4 | MIT, `data/policies/DELVEWHEEL-LICENSE` |
| delocate 0.13.0 | BSD-2-Clause, `data/policies/DELOCATE-LICENSE` |
| pkg2appimage excludelist | MIT, `data/policies/APPIMAGE-LICENSE` |

The exact sources and changes are listed in the
[policy documentation](https://github.com/MaxRev-Dev/libferry/blob/main/docs/policies.md).

Dependencies are not part of this crate and have their own licenses. A program that
you build with it contains them, among others LIEF (Apache-2.0) and apple-codesign
(MPL-2.0). The
[notices for the released programs](https://github.com/MaxRev-Dev/libferry/blob/main/THIRD-PARTY-NOTICES.md)
list them all.

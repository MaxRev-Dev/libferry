# Data model — libferry v1

Contract design; no source implementation. Types below describe the public
domain model and serialized shapes. See [plan format](contracts/plan-format.md)
and [config](contracts/config.md).

| Entity | Attributes | Validation / relationships |
|---|---|---|
| Target | RID, format, OS, ABI, architecture/slice set | One explicit target per plan; RID is canonical; target-aware path/name equality, compatible slices only. |
| InputSpec | target, ordered source roots/redist roots, target-prefix mappings, entry context, seed/extra list, output root, effective config | Paths host-local except target mapping keys. No implicit cwd or ambient host loader paths; relative config paths resolved against config dir, CLI source paths against invocation cwd then made absolute. |
| SourceIdentity | canonical host path, size, original SHA-256, aliases; stable ID | Dereference symlinks to real source; identical canonical source can be shared, same-name distinct conflicting files rejected. SHA-256 covers actual copied bytes. |
| Seed | source ID, role (library/executable/plugin), optional relative destination, keep identity | At least one seed; every native explicit plugin also seed. Excluded hard system lib cannot be seed. |
| Extra | source ID, role data or native-plugin, relative destination | Data copied unchanged, native plugin recursively scanned; regular file only; same final destination conflict fails. |
| BinaryMetadata | source ID, format, class/arch/ABI, slices, raw imports with kinds, self-identity, loader paths, symbol/ordinal metadata, version requirements, signature state | Parser-owned representation converted into backend-neutral values; no LIEF types in public API. Each shipped slice checked separately. |
| ResolutionContext | root seed/executable, importer, slice, inherited lookup paths | Context-sensitive edges and visited keys; guard cycles; record deterministic lookup decisions. |
| DependencyEdge | from source/context/slice, kind, raw name, required flag, resolution variant, ordered search trace | Bundled(to source ID), System(rule ID), OptionalMissing(reason); unresolved required → error, not an applicable plan. |
| SystemPolicy | version, target applicability, hard/soft rules, optional glibc floor, include/exclude overrides, provenance | No hard override; same resolved rules used for planning/check. |
| Layout/Preset | schema version, name, target set, destination templates per role, rename/lookup/identity rules, policy IDs | Data-driven; expand supported tokens only; relative destinations under output. PE requires flat closure. |
| RenameDecision | source ID, old logical basename, final basename, mode/reason | Keep explicit/public/runtime/signed names; suffix/hash before ABI version extension; target-collisions rejected. |
| Plan | schema version, target, absolute output root, effective config/policy, ordered sources, graph, members, edits, signatures, expected metadata, warnings | Immutable once serialized; strict version; deterministic stable order; no unresolved required edges. |
| Member | source ID, relative path, role, expected metadata or data digest | One unique destination per member; sources reused if same identity and destination. |
| EditAction | member path, selected slice(s), typed before/after metadata, selected editor path, retained invariants | Record action order and capabilities; apply exact plan only. Sign after final binary edit. |
| SigningAction | member path, slice set, ad-hoc/preserve, selected signing backend | Verify all shipped slices; portable verification on each host. |
| CheckReport / ApplyReport | schema v1, target, success, warnings/errors, findings, for apply final output root on success | Findings stable code, severity, path/slice/edge, message, attempt context; nonempty errors imply failure. |

## Identity and invariants

- Target names: linux-x64/arm64, osx-x64/arm64, win-x64, osx-universal2
  (fat two slices only; thinner requests may extract matching slice).
- Canonical library filename follows a seed's public filename or the compatible
  dependency identity (ELF SONAME, Mach-O leaf of install ID, PE import name);
  aliases mapped to canonical member and references rewritten if needed. Match
  emitted self-identity leaf to actual member name, preserving configured
  @rpath ID style. If a legacy package has multiple physical copies of aliases
  or a differing install-ID leaf, a canonical real-file output may differ:
  record/review that difference in GDAL parity, not silently allow a broken lookup.
  Distinct identities needing the same final path fail. Different resolution
  contexts must agree on a representable final relationship.
- Target-relative directory strings serialized with '/' separators; validate
  components for both host and target (case-fold PE names, reject Windows
  reserved names, reject unrepresentable Unicode/path encoding). Check also
  rejects collisions under host filesystem semantics. Native source fields are
  absolute UTF-8 host paths; nonrepresentable paths fail with diagnostics.
- Sources are never written. New output root must be absent, disjoint from
  source dirs and mapped paths. Stage regular files, no output links. File
  permissions preserve executable role where supported; no timestamps in plan.
- Context/slice edge records preserve import kind and requiredness; retain
  symbol/ordinal relationships and version constraints across rename.

## Lifecycle

Validated input → inspected graph → resolved layout/rename/edit/sign plan
→ serialized plan (read-only review) → preflight input identities and plan
structure → temporary staged copy → edit + immediate fresh parse for each
write → sign + verify/re-parse → final closure check → publish.
Any failed stage produces failure diagnostic, discards staging and leaves
sources/previous output unchanged. Check also starts at an existing folder
with explicit target/effective config; it is read-only and has no repair state.
Check examines native candidates (magic or expected native extension/role),
fails malformed/empty native bundles, and checks all present native members.
Only a plan supplies expected full membership and data digests.

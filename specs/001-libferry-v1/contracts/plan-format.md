# Saved plan contract (JSON schema version 1)

This describes the serialization contract, not an implemented schema or code.
Use strict serde validation and canonical ordering; JSON human-readable with
a final LF. No timestamp, random ID, incidental host values or process env.
Identical source identities, roots, target, effective config and absent output
destination produce byte-identical documents. Paths for actual sources/output
are absolute host-local UTF-8 paths; this is a review/apply artifact on the
planning host/filesystem, not a portable manifest to replay on arbitrary hosts.
Relative member destinations and target semantics are portable.

## Top-level object

| Field | Type | Required content |
|---|---|---|
| schema_version | integer | 1, independent of crate version |
| target | string | canonical RID |
| output_root | string | absolute host path, absent until apply |
| effective_config | object | fully resolved v1 settings (including target roots, policy data/rules/version/digests, layout, rename, signing preferences) |
| sources | array | unique stable source ID, canonical path, aliases, byte length, original SHA-256; include extras and all copied binaries |
| graph | array | edges with importing source ID, context/slice, raw import, kind, requiredness, resolution, attempts; resolution is tagged bundled(source ID), system(rule ID/reason), optional_missing(reason) |
| members | array | unique output-relative destination, source ID, role, final name, expected format/slices/imports/identity/loader paths/version metadata/signature state; non-binaries use source digest |
| edits | array | ordered typed per-member operations; member ref, slice selector, kind, before/after, chosen editing backend, expected retained metadata |
| signing | array | member ref, required slices, ad_hoc or preserve, chosen signing backend; runs after all edits |
| warnings | array | stable finding codes and evidence (e.g. missing weak edge, explicit exclusion/consent) |

Stable IDs assigned after sorting normalized source paths; arrays sorted by
documented phase/order key (sources by path, graph by importer/context/slice/
raw import/kind, members by relative path, signing by path). Edits ordered
by member and required operation sequence; preserve original ordered import lists
and ordered search roots/traces. Use explicit structs and sorted maps.
Preflight rejects duplicate IDs/destinations, dangling references, unsupported
target/version/backend operations, unknown fields, inconsistent effective
settings/actions/expected results, unsafe paths and source digest/size drift.
All required edges resolved or declared system; no ambiguous/lost edge.

## Actions and verification

- Copy each recorded source to its recorded relative path, checking source
  identity as copied. Data bytes must match SHA-256 after staging.
- Edit operation kinds: select_macho_slice, replace_import (incl. exact
  slice/kind), set_library_identity, set_lookup_paths, update_version_dependency,
  consented_pe_signature_removal. Each has expected before and after value;
  no arbitrary command execution. Backend choice is planned, never re-resolved.
  All resulting metadata and retained imports/symbols/slices verified by
  fresh parse after every backend write. A single editor write may perform
  a batch of planned operations if all verified.
- Signing records preserve or ad-hoc sign actions separately from edit; verify
  final slice signatures and re-parse. PE consent is explicit config decision,
  not a default; unchanged signed PE byte-identical.
- Run final check against planned members and effective policy before publish.
  Plan-aware later check verifies expected output metadata and data digests,
  not full edited-byte identity (Mach-O signature/backend serialization may
  differ between hosts). Source may be unavailable after successful apply;
  standalone check never needs source roots. An absent unrelated member cannot
  be detected without a supplied plan; check still fails a missing required
  dependency, malformed native candidate or empty native closure.

Versioning: v1 consumers reject unknown versions and fields without attempting
partial execution. Breaking changes require new schema version and tests;
no silent compatibility migration. JSON reports separately versioned.

## Diagnostics and exit status

Report schema_version=1, target, success (bool), findings array sorted by
severity/code/path/context; each finding has severity error/warning/info,
code, message, optional source/member, slice/edge, attempted paths and details.
Minimum stable codes: INVALID_CONFIG, UNSUPPORTED_TARGET, UNSUPPORTED_SCHEMA,
UNSUPPORTED_LOADER_FEATURE, PARSE_FAILED, ARCH_MISMATCH, UNRESOLVED_DEP,
OPTIONAL_MISSING, DESTINATION_CONFLICT, UNSAFE_PATH, INPUT_CHANGED,
SYSTEM_LEAK, GLIBC_FLOOR, IMPORT_MISMATCH, EDIT_UNSUPPORTED, EDIT_MISMATCH,
SIGNED_PE_REFUSED, PE_SIGNATURE_LOST, SIGNATURE_INVALID, IO_FAILED.
Failures include operation and relevant file; warnings never suppress errors.

# Saved JSON plan — schema version 1

Readable deterministic JSON. No timestamps or ambient host values.
Plan is usable on the planning filesystem: sources and output root are absolute
host paths, destination paths relative to output. No cross-host replay promise.

| Field | Contents |
|---|---|
| schema_version | integer 1 (independent of crate version) |
| policy_version | integer identifying reviewed policy data; missing or mismatched versions require replanning |
| target | canonical RID |
| output_root | absent host directory |
| config | resolved layout, rename and policy rules, roots and PE/Mach-O consent |
| files | array of planned files |
| warnings | contextual messages (e.g. absent weak dependency) |

Each planned file has source path, original SHA-256, relative destination,
kind (native or data), resolved import entries (old name/kind, bundled target
file or excluded system rule or missing weak edge), required edits and whether
to sign. Required edits record new import names, self-identity, lookup paths
and version-dependency changes when applicable, plus requested Mach-O slice
selection when input is fat, consented PE signature removal, and whether a Mach-O edit replaces a significant signature.
PE edit backend choice is recorded. This is one target graph expressed by file
and import entries; forwarded PE exports are required import edges with kind
`forward` and the resolved DLL basename including `.dll`. No separate graph
IDs, per-slice metadata or duplicate expected-output model. Preserve original metadata for comparison by inspecting
the source/copy at edit time.

Sort files by destination, use deterministic ordering for dependency/edit
entries; preserve semantically ordered roots and lookup paths. Same inputs and
config yield the same bytes. Reject unknown fields/versions, unsafe paths,
conflicts, malformed plans and changed input digests. No commands in plans.

## Apply

Copy into one temporary sibling directory, confirm each copied source digest;
inspect each native file, apply
only planned edits, fresh parse to confirm them and retained imports/symbols/
architecture. Ad-hoc sign modified, unsigned or invalidly signed Mach-O with
apple-codesign, verify and re-parse. Data files copied unchanged. Run ordinary standalone
check with recorded config/policy; rename temporary directory to absent
output on success, discard it on failure. Refuse existing output; no re-resolve
or stale source acceptance.

## Diagnostics

Return structured findings to library callers (severity, message, binary and
dependency/attempted path when relevant). CLI prints specific errors/warnings;
check may render JSON. No separate versioned diagnostic schema or exhaustive
error-code catalog. Missing required edges or verification failures make the
operation non-successful; weak optional warnings alone do not.

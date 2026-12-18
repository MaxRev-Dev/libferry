# Public library and CLI contract

## Library

- plan(request) returns Plan or an error; validate target/config, static
  discovery, deterministic JSON serialization.
- apply(plan) returns success or error; refuse stale source digests or existing
  output, copy/edit/sign/verify, publish by directory rename.
- check(request) returns a result with findings and success status; explicit
  directory/target/config, read-only, standalone (no saved plan required).
- Library owns configuration, loader semantics, names and policy; CLI only
  translates arguments and renders output. Public results contain actionable
  errors, warnings and metadata, not LIEF types.
- EditingBackend: inspect, capability check, edit staged file. LIEF for all
  formats; PE name-only edits fit in place, append a single read-only
  `.dllname` section, or use zero-filled read-only section padding;
  supported LIEF rebuilding is the last resort. The actual path is
  recorded per file. Fresh parsing verifies each write.
- SigningBackend: ad-hoc sign and verify Mach-O; apple-codesign only in v1.
  Keep these two traits; no additional provider/registry infrastructure.

## CLI

clap binary libferry, three commands:

| Command | Invocation |
|---|---|
| plan | libferry plan --target RID --seed PATH (repeat) --search-root DIR (repeat) --output DIR --plan-file PATH [--preset NAME_OR_PATH] [--config FILE] [--redist-root DIR] [--rename none/suffix/hash] [--suffix=-maxrev] [--keep GLOB (repeat)] [--allow-pe-signature-loss] [--allow-macho-signature-loss] |
| apply | libferry apply --plan-file PATH |
| check | libferry check --target RID --output DIR [--preset NAME_OR_PATH] [--config FILE] [--json] |

Explicit CLI values override config/preset; seed role inferred if omitted.
Config carries extra mappings, executable context, policy and layout options.
Check uses only output files and effective policy, not original search roots.
Apply takes the saved plan with no overrides. Plan-file outside source and
output; write JSON only on success, refuse replacing existing plan-file.
Human-readable diagnostics by default; check --json renders current structured
result; no extra independent report version. Exit 0 for success, nonzero for
failure (2 for invalid argument/config). No input execution or repair.

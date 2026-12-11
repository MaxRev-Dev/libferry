# Public API and CLI contracts

## Library API (Rust; design signatures in prose)

- plan(PlanRequest, backends) → Result<Plan, Error>; validates and discovers
  without writes, typed config/target inputs, emits deterministic plan through
  public serializers. Default backend set usable without CLI.
- apply(Plan, backends) → Result<ApplyReport, Error>; execute saved decisions,
  source digest preflight, stage, verify, publish absent output root.
- check(CheckRequest, backends) → Result<CheckReport, Error>; independent
  folder + explicit target, preset/config, optional plan, read-only.
  Report may contain errors (success=false); operational failures typed Error.
  Without plan, verify all native members present; with plan compare expected
  membership and data digests. Reject malformed/empty native bundles.
- Expose config load/merge, target parsing, plan/report decode/encode, default
  backend constructors and documented error/diagnostic types. The CLI never
  duplicates planning or policy. No process-global search paths or implicit
  host defaults. Public metadata is backend-neutral.
- EditingBackend: inspect file into normalized BinaryMetadata; assess edit
  capability; apply ordered actions to staged file only. LIEF backend all
  formats; in-place PE backend for fitting import name edits, LIEF fallback
  selected in plan when capabilities allow. Fresh parse of result always.
- SigningBackend: inspect/verify and ad-hoc sign Mach-O staged paths, default
  apple-codesign portable, optional macOS system signing alternative.
- Format resolver internal interfaces consume metadata, target context and
  effective policy; return deterministic bundled/system/optional/error edges.
  No execution of inspected libraries.

## CLI

Installed executable libferry; clap subcommands plan, apply, check. --help
and --version work without touching input. Each command can return JSON
reports or human diagnostics. Output messages do not pollute JSON stdout.

| Command | Invocation shape |
|---|---|
| plan | libferry plan --target RID --seed PATH (repeat) --search-root DIR (repeat) --output DIR --plan-file PATH [--preset NAME_OR_PATH] [--config FILE] [--redist-root DIR] [--rename none/suffix/hash] [--suffix=-maxrev] [--keep GLOB (repeat)] [--allow-pe-signature-loss] [--json] |
| apply | libferry apply --plan-file PATH [--json] |
| check | libferry check --target RID --output DIR [--preset NAME_OR_PATH] [--config FILE] [--plan-file PATH] [--json] |

Plan/check options can come from strict config; explicit CLI replaces fields
as described in [config](config.md); target/output required in effective request.
Seed flags default to binary role inferred from validated metadata, explicit
plugin role/dest via config; config supports target mappings, executable
context, extra mappings, glibc floor and policy overrides. Check uses no
source/build roots even if present in config. If --plan-file supplied to check,
use authoritative plan target/policy/actions and permit different output root
for relocated check; explicit conflicting target/config fails. Apply accepts
no overrides because plan contains destination and consent; re-plan to change.
Plan writes plan-file only after success (outside sources and output);
no source/destination mutations. Existing plan file is refused; no silent
overwrite. Human plan prints summary, --json writes plan JSON to stdout
in addition to requested plan-file. Apply/check --json output versioned reports.
Error diagnostics go to stderr; JSON format errors use versioned report on
stdout with nonzero status; any progress goes stderr only.

Exit codes: 0 success (warnings allowed), 1 plan/apply/check failed including
check violations, 2 argument/config/schema input validation failure. Under
library API, errors/report findings carry stable codes as specified in
[plan-format](plan-format.md). Check never repairs or executes inspected
binaries; native runtime success is established by separate trusted tests.

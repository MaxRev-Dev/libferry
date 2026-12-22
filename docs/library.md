# Rust library

The crate is not on crates.io. Add it from a checkout as a path dependency:

```toml
[dependencies]
libferry = { path = "/path/to/libferry/crates/libferry" }
```

It provides `plan(&Config)`, `apply(&Plan)` and `check(&Config)`. The library does
the discovery, editing, policy and verification work; the command-line tool only
turns arguments into a `Config`. The API may still change.

```rust
use libferry::config::{ConfigPatch, Preset};
use libferry::{CheckReport, Config, Plan, Result, apply, check, plan};
use std::path::{Path, PathBuf};

fn stage(toml: &str, config_dir: &Path) -> Result<Plan> {
    let input = ConfigPatch::from_toml(toml, config_dir)?;
    let config = Config::merge(&Preset::flat()?, Some(input),
                               ConfigPatch::default(), config_dir)?;
    let saved = plan(&config)?;
    apply(&saved)?;
    Ok(saved)
}

fn verify_existing(config: &Config, moved: PathBuf) -> Result<CheckReport> {
    let mut existing = config.clone();
    existing.output = moved;
    check(&existing)
}
```

`config_dir` must be an absolute path. Failures are errors with structured
diagnostics. `check` returns `Ok` even when it finds problems, so call
`CheckReport::success()` and read its findings.

## Saved plans

`Plan::to_json`, `Plan::from_json` and `Plan::save` use the same format as the
command line. `save` never overwrites a file.

A plan (schema version 1) records:

- the schema and policy data versions, target, output folder and effective
  settings;
- for each file: absolute source path, SHA-256, destination, kind and role,
  each import and how it was resolved (bundled, system, or a missing optional
  "weak" import), the edits, the Windows editing method and fallback reason, and
  whether it will be signed;
- warnings found while planning.

Review it before applying. `apply` refuses stale sources, invalid edits and plans
made with a different policy data version (plan again in that case).

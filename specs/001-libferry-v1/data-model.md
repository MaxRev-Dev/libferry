# Data model — libferry v1

Use a small set of backend-neutral structs, not separate services or registries.

| Entity | Fields and rules |
|---|---|
| Target | One of five RIDs; derive OS, architecture and ABI. Thin Mach-O output; inspect only requested slice in a fat input. |
| Config | Explicit target, seeds, ordered search/redist roots, target path mappings, optional executable context, output path, selected literal layout, policies, rename mode/keep patterns, extras and PE and Mach-O signature-loss consent. |
| Seed / extra | Host source path, role (library/executable/plugin/data), optional relative destination; native plugins add seeds, data copied byte-for-byte. |
| BinaryMetadata | Format/architecture, imports (kind/name, required or weak), self-identity, lookup paths, relevant symbols/version requirements, signature state. Only selected architecture; no public LIEF types. |
| Dependency | Importer, original import name/kind, resolved source or system rule or optional-missing reason; enough context during traversal for loader order. |
| Plan | Schema version, target/output, effective config/policy, ordered planned files and warnings. |
| Planned file | Canonical source path and SHA-256 of original bytes, destination relative to output, role, dependency decisions, rename/edit changes, signing requirement. |
| Check result | Success/failure with findings identifying concrete binary/dependency and reason. |

## Rules

- Deduplicate the same canonical resolved source, not unrelated files with the
  same basename. Canonical filename follows public entry name or native
  dependency identity (ELF SONAME / Mach-O install-ID leaf / PE basename);
  rewrite alias references to the chosen real output file. Conflicting output
  names fail (case-insensitive on PE and check host collisions).
- Validate target architecture and loader syntax; no ambient host search paths.
  Explicit roots/mappings are host paths describing target inputs. Never bundle
  hard-excluded system libraries. Missing required dependencies fail; missing
  weak Mach-O reference is a warning.
- Relative output paths must remain under the output root; dereference input
  symlinks, never output symlinks. Reject overlapping input/output and existing
  output. Plan uses original SHA-256 so changed sources refuse apply.
- Plan is deterministic. Apply copies into a temporary sibling, verifies each
  edited output and signature and checks closure, then renames to the absent
  output. Failure discards temporary directory; sources remain intact.
- Check independently verifies native members present; no plan, repair,
  transaction state, or runtime loading.

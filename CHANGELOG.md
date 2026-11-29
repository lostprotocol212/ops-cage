# Changelog

## [1.2.0] - 2026-11-28
### Added
- Modularized `src/` architecture (`ansi`, `redact`, `guardrails`, `scanner`, `sarif`, `proxy`, `mcp`, `completions`) with TypeScript declarations (`types/index.d.ts`).
- Recursive `scanDirectory` auto-discovery honoring `.opscageignore` and `# ops-cage:allow` inline suppressions.
- Schema-valid SARIF 2.1.0 output (`--sarif`), root `action.yml`, non-root `Dockerfile`, `server.json`, and `NO_COLOR` / shell completions.
### Changed
- Standardized `clig.dev` exit codes (`0` pass, `1` violation, `2` CLI usage error).

## [1.1.0] - 2026-11-28
- Added transparent `proxy -- <cmd>` stdio firewall, linear-time redaction, and bounded inputs.

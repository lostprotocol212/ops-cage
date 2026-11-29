# ops-cage

[![CI](https://github.com/lostprotocol212/ops-cage/actions/workflows/ci.yml/badge.svg)](https://github.com/lostprotocol212/ops-cage/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![Zero Dependencies](https://img.shields.io/badge/dependencies-0-emerald.svg)](#) [![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-code-scanning--action) [![MCP Ready](https://img.shields.io/badge/MCP-stdio%20%2B%20proxy-purple.svg)](#mcp-firewall-proxy--mcp-mode)

Zero-dependency **secret redactor**, **destructive shell guardrail**, **transparent stdio MCP firewall proxy**, and **SARIF 2.1.0** `.mcp.json` security scanner for AI coding agents (Claude Code, Cursor, Codex, Gemini CLI, Antigravity).

![ops-cage terminal preview](assets/demo.svg)

---

## Architecture

```mermaid
flowchart LR
  Agent["AI Coding Agent<br/>(Claude / Cursor / Codex)"] -->|"JSON-RPC tools/call"| Proxy["ops-cage proxy"]
  Proxy -->|"checkCommand (OC-CMD-001..007)"| Guard{"Safe Command?"}
  Guard -->|"No"| Block["Return isError: true<br/>(Child Never Runs)"]
  Guard -->|"Yes"| Child["Child MCP Server"]
  Child -->|"JSON-RPC result"| Redact["redactSecrets (Linear + Entropy)"]
  Redact -->|"Clean payload"| Agent
```

---

## Quickstart (Zero Install)

```bash
# Audit an entire repo (.mcp.json, .cursor/mcp.json, claude_desktop_config.json, .env*)
npx ops-cage scan .

# Emit SARIF 2.1.0 for GitHub Code Scanning
npx ops-cage scan . --sarif > ops-cage.sarif

# Wrap any MCP server behind the ops-cage stdio firewall proxy
npx ops-cage proxy -- npx @modelcontextprotocol/server-filesystem ./src

# Validate a shell command before agent execution (exit 0 pass / 1 blocked / 2 usage)
npx ops-cage guard "sudo rm -rf /*"

# Scrub secrets cleanly from piped logs (respects inline '# ops-cage:allow')
cat .env | npx ops-cage redact
```

---

## CLI & Exit Codes (`clig.dev` Compliant)

| Command / Flag | Purpose | Exit Codes |
| --- | --- | --- |
| `ops-cage scan [file|dir]` | Scan single JSON/env file or auto-discover project configs | `0` pass · `1` `>= --fail-on` · `2` usage |
| `ops-cage redact [file]` | Linear-time + Shannon-entropy secret scrubbing | `0` success |
| `ops-cage guard "<cmd>"` | Evaluate shell command against `OC-CMD-001..007` | `0` allowed · `1` blocked · `2` usage |
| `ops-cage exec [--redact] -- <cmd>` | Execute child binary if guardrails pass (no `shell: true`) | Child exit code · `1` blocked |
| `ops-cage proxy -- <cmd>` | Transparent stdio MCP firewall + response scrubber | Proxies child exit code |
| `ops-cage completion <shell>` | Print `bash`, `zsh`, `fish`, or `pwsh` completions | `0` success · `2` invalid shell |
| `--sarif` / `--json` / `--share` | Machine SARIF 2.1.0, JSON, or Markdown table output | — |
| `--no-color` / `NO_COLOR=1` | Strip ANSI escapes for deterministic CI logs | — |

---

## GitHub Code Scanning & Action

```yaml
- uses: lostprotocol212/ops-cage@v1
  with:
    path: '.'
    fail-on: 'high'
    sarif-output: 'ops-cage.sarif'
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: 'ops-cage.sarif'
```

---

## MCP Firewall Proxy & `--mcp` Mode

```json
{
  "mcpServers": {
    "ops-cage": { "command": "npx", "args": ["ops-cage@1.2.0", "--mcp"] },
    "guarded-fs": { "command": "npx", "args": ["ops-cage@1.2.0", "proxy", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@2026.1.0", "."] }
  }
}
```

## Programmatic TypeScript / ESM SDK

```ts
import { scanDirectory, checkCommand, redactSecrets, toSarif } from 'ops-cage';

const report = scanDirectory('.');
const sarif = toSarif(report);
```

Prefer browser zero-signup scanning or short-lived 60–3600s server-enforced Ed25519 SSH leases? See [Free MCP Security Scanner](https://serversareup.com/tools/mcp-security-scanner) and [ServersAreUp MCP Docs](https://serversareup.com/docs/mcp).

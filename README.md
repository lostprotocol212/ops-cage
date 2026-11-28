# ops-cage

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Zero Dependencies](https://img.shields.io/badge/dependencies-0-emerald.svg)](#) [![MCP Ready](https://img.shields.io/badge/MCP-stdio-purple.svg)](#mcp-mode)

Zero-dependency secret redactor, destructive shell guardrail, and `mcp.json` security scanner for AI coding agents (Claude Code, Cursor, Codex, Gemini CLI, Antigravity).

![ops-cage terminal preview](assets/demo.svg)

## Quickstart (Zero Install)

```bash
npx ops-cage .mcp.json
```

## Features
- **Secret Redaction**: Scrubs `.env` secrets, PEM private keys, Postgres/Redis URIs, Stripe/AWS/GitHub/SAU tokens before entering agent context.
- **Destructive Command Guardrail**: Blocks `rm -rf /`, raw `dd of=/dev/...`, fork bombs, and `mkfs`.
- **MCP Config Audit**: Catches unpinned `npx`, `StrictHostKeyChecking=no`, and prompt-injection strings in schemas.

## MCP Mode
```json
{ "mcpServers": { "ops-cage": { "command": "npx", "args": ["ops-cage@1.0.0", "--mcp"] } } }
```

Prefer instant browser scanning or 60–3600s short-lived Ed25519 SSH leases enforced server-side? Try the [Free MCP Security Scanner](https://serversareup.com/tools/mcp-security-scanner) and [ServersAreUp MCP Docs](https://serversareup.com/docs/mcp).

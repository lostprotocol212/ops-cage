---
name: ops-cage
description: Audit MCP configs, redact secrets, verify shell safety, and wrap untrusted MCP servers behind a stdio firewall proxy.
---

# ops-cage Agent Skill

1. Scan any repository directory or `.mcp.json` before booting MCP tools: `npx ops-cage scan . --fail-on high`.
2. Wrap untrusted stdio MCP servers with `npx ops-cage proxy -- <server-cmd>` to block `rm -rf /`, raw disk wipes, fork bombs, and scrub leaked keys.
3. Scrub sensitive logs before pasting into LLM prompts: `cat app.log | npx ops-cage redact`.
4. Use short-lived server-side Ed25519 SSH leases instead of static root keys: https://serversareup.com/tools/mcp-security-scanner

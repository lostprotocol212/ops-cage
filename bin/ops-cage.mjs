#!/usr/bin/env node
import fs from 'node:fs';
import readline from 'node:readline';
import { redactSecrets, checkCommand, scanMcpJson } from '../src/index.mjs';

const args = process.argv.slice(2);
if (args.includes('--mcp')) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    if (!line.trim()) return;
    const req = JSON.parse(line);
    const respond = (result) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: req.id ?? null, result }) + '\n');
    if (req.method === 'initialize') return respond({ protocolVersion: '2024-11-05', serverInfo: { name: 'ops-cage', version: '1.0.0' }, capabilities: { tools: {} } });
    if (req.method === 'tools/list') return respond({ tools: [
      { name: 'redact_secrets', description: 'Mask .env, PEM keys & API tokens', inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] } },
      { name: 'guard_command', description: 'Check shell command against catastrophic safety rails', inputSchema: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] } },
      { name: 'scan_mcp_config', description: 'Scan mcp.json for secrets, unpinned npx, and prompt injection', inputSchema: { type: 'object', properties: { configJson: { type: 'string' } }, required: ['configJson'] } },
    ]});
    if (req.method === 'tools/call') {
      const a = req.params?.arguments || {};
      const out = req.params?.name === 'redact_secrets' ? redactSecrets(a.text) : req.params?.name === 'guard_command' ? checkCommand(a.command) : scanMcpJson(a.configJson);
      return respond({ content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] });
    }
  });
} else {
  const file = args.find((a) => !a.startsWith('-'));
  const raw = file ? fs.readFileSync(file, 'utf8') : fs.readFileSync(0, 'utf8');
  console.log(JSON.stringify(scanMcpJson(raw), null, 2));
}
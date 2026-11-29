import readline from 'node:readline';
import { checkCommand } from './guardrails.mjs';
import { MAX_LINE_BYTES, redactSecrets } from './redact.mjs';
import { scanMcpJson } from './scanner.mjs';

export const MCP_TOOLS = [
  {
    name: 'redact_secrets',
    description: 'Scrub .env values, PEM private keys, JWTs, DB URIs, and cloud API tokens cleanly in linear time.',
    inputSchema: {
      type: 'object',
      properties: { text: { type: 'string', description: 'Raw text, log output, or .env content to redact.' } },
      required: ['text'],
    },
  },
  {
    name: 'guard_command',
    description: 'Evaluate a shell command against destructive filesystem, disk-wipe, pipe-to-shell, fork-bomb, and firewall lockout rules.',
    inputSchema: {
      type: 'object',
      properties: { command: { type: 'string', description: 'Shell command string to inspect.' } },
      required: ['command'],
    },
  },
  {
    name: 'scan_mcp_config',
    description: 'Audit an mcp.json / Claude / Cursor configuration for plaintext secrets, unpinned npx/uvx, insecure SSH flags, and tool poisoning.',
    inputSchema: {
      type: 'object',
      properties: { configJson: { type: 'string', description: 'Raw mcp.json / config text to scan.' } },
      required: ['configJson'],
    },
  },
];

export function handleMcpMessage(req, { version = '1.2.0' } = {}) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }
  const hasId = req.id !== undefined && req.id !== null;
  const method = req.method;

  if (typeof method === 'string' && method.startsWith('notifications/')) return null;
  if (method === 'initialized') return null;
  if (method === 'ping') return hasId ? { jsonrpc: '2.0', id: req.id, result: {} } : null;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: req.id ?? null,
      result: {
        protocolVersion: req.params?.protocolVersion || '2025-03-26',
        serverInfo: { name: 'ops-cage', version },
        capabilities: { tools: {} },
      },
    };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id: req.id ?? null, result: { tools: MCP_TOOLS } };
  }
  if (method === 'tools/call') {
    const name = req.params?.name;
    const args = req.params?.arguments && typeof req.params.arguments === 'object' ? req.params.arguments : {};
    if (name === 'redact_secrets') {
      if (typeof args.text !== 'string') {
        return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: 'Error: `text` string is required' }], isError: true } };
      }
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: JSON.stringify(redactSecrets(args.text), null, 2) }] } };
    }
    if (name === 'guard_command') {
      if (typeof args.command !== 'string') {
        return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: 'Error: `command` string is required' }], isError: true } };
      }
      const verdict = checkCommand(args.command);
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: JSON.stringify(verdict, null, 2) }], isError: !verdict.allowed } };
    }
    if (name === 'scan_mcp_config') {
      if (typeof args.configJson !== 'string') {
        return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: 'Error: `configJson` string is required' }], isError: true } };
      }
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: JSON.stringify(scanMcpJson(args.configJson), null, 2) }] } };
    }
    return {
      jsonrpc: '2.0',
      id: req.id ?? null,
      result: { content: [{ type: 'text', text: `Unknown tool: ${String(name)}` }], isError: true },
    };
  }
  if (!hasId) return null;
  return { jsonrpc: '2.0', id: req.id, error: { code: -32601, message: `Method not found: ${String(method)}` } };
}

export function startMcpServer({ input = process.stdin, output = process.stdout, version = '1.2.0' } = {}) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    if (Buffer.byteLength(trimmed, 'utf8') > MAX_LINE_BYTES) {
      output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'JSON-RPC frame exceeds 2 MB limit' } })}\n`);
      return;
    }
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
      return;
    }
    const res = handleMcpMessage(req, { version });
    if (res) output.write(`${JSON.stringify(res)}\n`);
  });
  return rl;
}

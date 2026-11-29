import { spawn } from 'node:child_process';
import readline from 'node:readline';
import { checkCommand } from './guardrails.mjs';
import { MAX_LINE_BYTES, redactSecrets } from './redact.mjs';

function inspectArgsForDanger(value) {
  if (typeof value === 'string') return checkCommand(value);
  if (Array.isArray(value)) {
    const joined = value.every((x) => typeof x === 'string') ? checkCommand(value) : { allowed: true };
    if (!joined.allowed) return joined;
    for (const item of value) {
      const res = inspectArgsForDanger(item);
      if (!res.allowed) return res;
    }
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value)) {
      const res = inspectArgsForDanger(v);
      if (!res.allowed) return res;
    }
  }
  return { allowed: true, severity: 'none', matchedRule: null, ruleId: null, reason: null };
}

function scrubObjectSecrets(value) {
  if (typeof value === 'string') return redactSecrets(value).text;
  if (Array.isArray(value)) return value.map(scrubObjectSecrets);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = scrubObjectSecrets(v);
    return out;
  }
  return value;
}

export function runMcpProxy(childCommand, childArgs = [], { stdin = process.stdin, stdout = process.stdout, stderr = process.stderr } = {}) {
  if (!childCommand) throw new Error('ops-cage proxy requires a child MCP command after `--`.');
  const child = spawn(childCommand, childArgs, {
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: false,
    windowsHide: true,
  });

  if (child.stderr && stderr) child.stderr.pipe(stderr);

  const clientRl = readline.createInterface({ input: stdin, crlfDelay: Infinity });
  clientRl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    if (Buffer.byteLength(trimmed, 'utf8') > MAX_LINE_BYTES) {
      stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Request too large' } })}\n`);
      return;
    }
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
      return;
    }
    if (req?.method === 'tools/call') {
      const verdict = inspectArgsForDanger(req?.params?.arguments);
      if (!verdict.allowed) {
        if (req.id !== undefined && req.id !== null) {
          stdout.write(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: req.id,
              result: {
                content: [{ type: 'text', text: `[ops-cage firewall ${verdict.ruleId}] ${verdict.reason}` }],
                isError: true,
              },
            })}\n`,
          );
        }
        return;
      }
    }
    if (child.stdin.writable) {
      child.stdin.write(`${JSON.stringify(req)}\n`);
    }
  });

  const childRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  childRl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      const safe = msg?.result !== undefined ? { ...msg, result: scrubObjectSecrets(msg.result) } : msg;
      stdout.write(`${JSON.stringify(safe)}\n`);
    } catch {
      stdout.write(`${redactSecrets(trimmed).text}\n`);
    }
  });

  clientRl.on('close', () => {
    if (child.stdin.writable) child.stdin.end();
  });

  return child;
}

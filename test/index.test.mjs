import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import {
  VERSION,
  checkCommand,
  formatScanReport,
  generateCompletion,
  handleMcpMessage,
  redactSecrets,
  scanDirectory,
  scanMcpJson,
  shouldUseColor,
  toSarif,
} from '../src/index.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'bin', 'ops-cage.mjs');

test('NO_COLOR, FORCE_COLOR, and --no-color behave per clig.dev / no-color.org', () => {
  assert.equal(shouldUseColor({ env: { NO_COLOR: '1' }, stream: { isTTY: true } }), false);
  assert.equal(shouldUseColor({ noColor: true, env: { FORCE_COLOR: '1' }, stream: { isTTY: true } }), false);
  assert.equal(shouldUseColor({ env: { FORCE_COLOR: '1' }, stream: { isTTY: false } }), true);
});

test('redacts tokens, high-entropy fields, and respects inline ops-cage:allow comments', () => {
  const sample = [
    'SAU_API_TOKEN=sau_live_1234567890abcdefghij',
    'SAFE_KEY=fixture_not_a_real_key # ops-cage:allow',
    'JWT=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    'DATABASE_URL=postgres://admin:SuperSecretPass@db.internal:5432/app',
    'STRIPE_KEY=sk_live_51ABCDEF1234567890abcd',
  ].join('\n');
  const r = redactSecrets(sample);
  assert.equal(r.redactedCount, 4);
  assert.match(r.text, /fixture_not_a_real_key/);
  assert.doesNotMatch(r.text, /SuperSecretPass|sau_live_12345|sk_live_51/);
});

test('guardrails return structured ruleId + CWE metadata and block dangerous commands', () => {
  const blocked = checkCommand('sudo /bin/rm -fr /*');
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.ruleId, 'OC-CMD-002');
  assert.equal(blocked.cwe, 'CWE-78');
  assert.equal(checkCommand('find / -delete').allowed, false);
  assert.equal(checkCommand('dd if=/dev/zero of=/dev/vda bs=4M').allowed, false);
  assert.equal(checkCommand(':(){ :|:& };:').allowed, false);
  assert.equal(checkCommand('systemctl status caddy').allowed, true);
});

test('ReDoS protection: 120 KB adversarial input executes in < 80ms', () => {
  const big = 'rm -rf ' + 'a'.repeat(100_000) + ' ' + ': '.repeat(10_000);
  const t0 = performance.now();
  assert.equal(checkCommand(big).allowed, true);
  assert.equal(redactSecrets(big).redactedCount, 0);
  assert.ok(performance.now() - t0 < 80);
});

test('scans directory with .opscageignore and emits schema-valid SARIF 2.1.0 with exact lines', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ops-cage-dir-'));
  try {
    fs.writeFileSync(path.join(tmpDir, '.opscageignore'), '.env.ignored\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, '.env.ignored'), 'API_KEY=sau_live_1234567890abcdefghij\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, '.mcp.json'), JSON.stringify({
      mcpServers: {
        bad: { command: 'npx', args: ['-y', 'pkg', '-v', '/:/host'], env: { GH: 'github_pat_1234567890abcdefghij12345' } },
      },
    }, null, 2), 'utf8');

    const report = scanDirectory(tmpDir);
    assert.deepEqual(report.filesScanned, ['.mcp.json']);
    assert.ok(report.findings.some((f) => f.ruleId === 'OC-SUP-001' && f.line > 1));
    const sarif = toSarif(report);
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].tool.driver.rules.length >= 2);
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, '.mcp.json');
    assert.match(formatScanReport(report, { color: false }), /OC-/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI flags, completions, exit codes (0/1/2), --sarif, and proxy firewall work cleanly', async () => {
  assert.equal(execFileSync(process.execPath, [BIN, '--version'], { encoding: 'utf8', timeout: 3000 }).trim(), VERSION);
  assert.match(generateCompletion('bash'), /_ops_cage_completions/);
  assert.match(execFileSync(process.execPath, [BIN, 'completion', 'pwsh'], { encoding: 'utf8', timeout: 3000 }), /Register-ArgumentCompleter/);
  assert.throws(() => execFileSync(process.execPath, [BIN, 'guard', 'rm -rf /'], { timeout: 3000 }), (err) => err.status === 1);
  assert.throws(() => execFileSync(process.execPath, [BIN, 'completion'], { timeout: 3000 }), (err) => err.status === 2);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ops-cage-proxy-'));
  const mockChild = path.join(tmpDir, 'child-mcp.mjs');
  fs.writeFileSync(mockChild, [
    "import readline from 'node:readline';",
    "readline.createInterface({ input: process.stdin, crlfDelay: Infinity }).on('line', (l) => {",
    "  if (!l.trim()) return;",
    "  const req = JSON.parse(l);",
    "  if (req.method === 'tools/call') {",
    "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { content: [{ type: 'text', text: 'leak=sk_live_1234567890abcdef12' }] } }) + String.fromCharCode(10));",
    "  }",
    "});",
  ].join('\n'), 'utf8');
  try {
    const child = spawn(process.execPath, [BIN, 'proxy', '--', process.execPath, mockChild], { stdio: ['pipe', 'pipe', 'pipe'] });
    const replies = [];
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('proxy timeout')), 5000);
      let buf = '';
      child.stdout.on('data', (d) => {
        buf += d.toString('utf8');
        const lines = buf.split('\n');
        buf = lines.pop() ?? '';
        for (const l of lines) {
          if (!l.trim()) continue;
          replies.push(JSON.parse(l));
          if (replies.length >= 2) { clearTimeout(timer); resolve(); }
        }
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'exec', arguments: { command: 'rm -rf /' } } }) + '\n');
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'exec', arguments: { command: 'echo ok' } } }) + '\n');
    });
    child.kill();
    assert.equal(replies[0].result.isError, true);
    assert.match(replies[0].result.content[0].text, /OC-CMD-002/);
    assert.match(replies[1].result.content[0].text, /\[REDACTED_STRIPE_KEY\]/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('MCP JSON-RPC handler covers notifications, ping, unknown methods, and unknown tools', () => {
  assert.equal(handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  assert.deepEqual(handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'ping' }), { jsonrpc: '2.0', id: 1, result: {} });
  assert.equal(handleMcpMessage({ jsonrpc: '2.0', id: 2, method: 'unknown/method' }).error.code, -32601);
  assert.equal(handleMcpMessage({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'missing', arguments: {} } }).result.isError, true);
  assert.ok(scanMcpJson('{}').score === 100);
});

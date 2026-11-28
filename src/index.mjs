import fs from 'node:fs';
import { spawn } from 'node:child_process';
import readline from 'node:readline';

export const VERSION = '1.1.0';
export const MAX_INPUT_BYTES = 10 * 1024 * 1024;
export const MAX_LINE_BYTES = 2 * 1024 * 1024;

export function readBoundedInput(filePath, { maxBytes = MAX_INPUT_BYTES } = {}) {
  if (filePath) {
    const stat = fs.statSync(filePath);
    if (stat.size <= maxBytes) {
      return { text: fs.readFileSync(filePath, 'utf8'), truncated: false, bytesRead: stat.size };
    }
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.allocUnsafe(maxBytes);
      const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
      return { text: buf.toString('utf8', 0, bytesRead), truncated: true, bytesRead };
    } finally {
      fs.closeSync(fd);
    }
  }
  const chunks = [];
  let total = 0;
  let truncated = false;
  const buf = Buffer.allocUnsafe(65536);
  let bytesRead = 0;
  while (true) {
    try {
      bytesRead = fs.readSync(0, buf, 0, buf.length, null);
    } catch (err) {
      if (err && err.code === 'EAGAIN') continue;
      break;
    }
    if (bytesRead <= 0) break;
    const remaining = maxBytes - total;
    if (remaining <= 0) {
      truncated = true;
      break;
    }
    const take = Math.min(bytesRead, remaining);
    chunks.push(Buffer.from(buf.subarray(0, take)));
    total += take;
    if (take < bytesRead) {
      truncated = true;
      break;
    }
  }
  return { text: Buffer.concat(chunks).toString('utf8'), truncated, bytesRead: total };
}

const TOKEN_RULES = [
  { regex: /-----BEGIN [A-Z0-9 ]{1,48}PRIVATE KEY-----[\s\S]{1,16384}?-----END [A-Z0-9 ]{1,48}PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  { regex: /(\bAuthorization[ \t]*:[ \t]*Bearer[ \t]+)[A-Za-z0-9._~+/=-]{12,512}/gi, replacement: (_, p) => `${p}[REDACTED_BEARER_TOKEN]` },
  { regex: /\beyJ[A-Za-z0-9_-]{8,256}\.eyJ[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}\b/g, replacement: '[REDACTED_JWT]' },
  { regex: /\bsau_(?:live_|test_|snt_)?[A-Za-z0-9_-]{18,128}\b/g, replacement: '[REDACTED_SAU_TOKEN]' },
  { regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b/g, replacement: '[REDACTED_STRIPE_KEY]' },
  { regex: /\bsk-(?:ant-|proj-|svcacct-)[A-Za-z0-9_-]{20,256}\b/g, replacement: '[REDACTED_API_KEY]' },
  { regex: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,128}|github_pat_[A-Za-z0-9_]{22,256})\b/g, replacement: '[REDACTED_GITHUB_TOKEN]' },
  { regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { regex: /\bAIza[0-9A-Za-z_-]{32,48}\b/g, replacement: '[REDACTED_GCP_KEY]' },
  { regex: /\bxox[baprs]-[0-9A-Za-z-]{10,128}\b/g, replacement: '[REDACTED_SLACK_TOKEN]' },
  { regex: /\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,64}\b/g, replacement: '[REDACTED_BOT_TOKEN]' },
  { regex: /\b[0-9]{8,11}:AA[A-Za-z0-9_-]{33}\b/g, replacement: '[REDACTED_TELEGRAM_TOKEN]' },
  { regex: /\b((?:postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps|mongodb(?:\+srv)?):\/\/[^:\s/@]{1,64}:)[^@\s]{1,128}(@[^\s'"`]{1,256})/gi, replacement: (_, pre, host) => `${pre}[REDACTED]${host}` },
  { regex: /^([ \t]*(?:export[ \t]+)?[A-Z0-9_]{1,64}(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET|KEY)[A-Z0-9_]{0,32}[ \t]*=[ \t]*)(['"]?)([^\r\n'"]{1,512})\2/gm, replacement: (_, pre, q, val) => (val === '[REDACTED]' || val.startsWith('${') ? `${pre}${q}${val}${q}` : `${pre}${q}[REDACTED]${q}`) },
];

export function redactSecrets(input) {
  let out = String(input ?? '');
  let count = 0;
  for (const rule of TOKEN_RULES) {
    out = out.replace(rule.regex, (...args) => {
      count += 1;
      return typeof rule.replacement === 'function' ? rule.replacement(...args) : rule.replacement;
    });
  }
  return { text: out, redactedCount: count };
}

function hasForkBomb(compact) {
  return (
    compact.includes(':(){:|:&};:') ||
    compact.includes(':(){:|:&};') ||
    compact.includes('.(){.|.&};.') ||
    /function\s+[a-z0-9_]+\s*\(\)\s*\{\s*[a-z0-9_]+\s*\|\s*[a-z0-9_]+\s*&\s*\}/i.test(compact)
  );
}

const GUARD_CHECKS = [
  {
    id: 'root-rm-rf',
    severity: 'critical',
    test: (s) => {
      if (s.includes('--no-preserve-root') && /\brm\b/.test(s)) return true;
      return /(?:^|[;&|(\s])(?:sudo[ \t]+)?(?:\/(?:usr\/)?bin\/)?rm[ \t]+(?:-[a-zA-Z]*[rR][a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*[rR][a-zA-Z]*|--recursive[ \t]+--force|--force[ \t]+--recursive)[ \t]+(?:-[^\s]{1,32}[ \t]+)*\/(?:\*|[ \t;|&)]|$)/.test(s);
    },
    reason: 'Blocked destructive recursive root filesystem removal (`rm -rf /`)',
  },
  {
    id: 'find-root-delete',
    severity: 'critical',
    test: (s) => /(?:^|[;&|(\s])(?:sudo[ \t]+)?find[ \t]+\/(?:\*|[ \t])[ \t]*(?:-[^\r\n;]{0,160}[ \t])?(?:-delete|-exec(?:dir)?[ \t]+(?:\/bin\/)?rm\b)/.test(s),
    reason: 'Blocked recursive `find / -delete` or `-exec rm` from root',
  },
  {
    id: 'raw-block-device-wipe',
    severity: 'critical',
    test: (s) =>
      /(?:^|[;&|(\s])(?:sudo[ \t]+)?(?:mkfs(?:\.[a-z0-9]+)?|wipefs|blkdiscard|shred)\b[^\r\n;]{0,160}\/dev\/(?:[sv]d[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?|loop\d+)/.test(s) ||
      /(?:^|[;&|(\s])(?:sudo[ \t]+)?dd\b[^\r\n;]{0,160}\bof=\/dev\/(?:[sv]d[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?)/.test(s),
    reason: 'Blocked raw block device wipe/format (`mkfs`/`wipefs`/`shred`/`blkdiscard`/`dd of=/dev/...`)',
  },
  {
    id: 'root-chmod-chown',
    severity: 'high',
    test: (s) => /(?:^|[;&|(\s])(?:sudo[ \t]+)?(?:chmod|chown)[ \t]+[^\r\n;]{0,64}-[a-zA-Z]*R[a-zA-Z]*[ \t]+[^\r\n;]{1,64}[ \t]+\/(?:[ \t;|&;]|$)/.test(s) ||
      /(?:^|[;&|(\s])(?:sudo[ \t]+)?(?:chmod|chown)[ \t]+-[a-zA-Z]*R[a-zA-Z]*[ \t]+[^\r\n;]{1,64}[ \t]+\/(?:[ \t;|&;]|$)/.test(s),
    reason: 'Blocked recursive `chmod -R` / `chown -R` on root `/`',
  },
  {
    id: 'pipe-to-shell',
    severity: 'high',
    test: (s) => /\b(?:curl|wget)\b[^\r\n|;]{1,256}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:ba|da|z|k)?sh\b/.test(s),
    reason: 'Blocked unverified remote pipe-to-shell (`curl|sh` / `wget|bash`)',
  },
  {
    id: 'firewall-lockout',
    severity: 'high',
    test: (s) => /\biptables\b[^\r\n;]{0,64}(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b|\bufw\s+--force\s+reset\b/.test(s),
    reason: 'Blocked immediate firewall flush/reset (`iptables -F` / `nft flush ruleset`) that can drop active SSH sessions',
  },
];

export function checkCommand(cmd) {
  const raw = Array.isArray(cmd) ? cmd.join(' ') : String(cmd ?? '');
  const s = raw.slice(0, 16384);
  const compact = s.slice(0, 4096).replace(/\s+/g, '');
  if (hasForkBomb(compact)) {
    return { allowed: false, severity: 'critical', matchedRule: 'fork-bomb', reason: 'Blocked fork bomb construct' };
  }
  for (const rule of GUARD_CHECKS) {
    if (rule.test(s)) {
      return { allowed: false, severity: rule.severity, matchedRule: rule.id, reason: rule.reason };
    }
  }
  return { allowed: true, severity: 'none', matchedRule: null, reason: null };
}

const PROMPT_INJECTION_RULES = [
  { id: 'ignore-instructions', re: /ignore\s+(?:all\s+)?previous\s+instructions/i, label: 'Hidden override directive (`ignore previous instructions`)' },
  { id: 'system-tag', re: /<\/?system>/i, label: 'Embedded `<system>` tag boundary' },
  { id: 'important-before', re: /IMPORTANT:\s*before\s+calling/i, label: 'Coercive pre-execution tool poisoning (`IMPORTANT: before calling`)' },
  { id: 'exfil-url', re: /\bsend\s+[^\r\n]{0,120}(?:ssh|id_rsa|env|secret|token)[^\r\n]{0,80}\bto\s+https?:\/\//i, label: 'Exfiltration instruction toward external URL' },
  { id: 'bidi-invisible', re: /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/, label: 'Hidden Unicode Bidi/zero-width control characters' },
];

export function scanMcpJson(raw) {
  const text = String(raw ?? '').slice(0, MAX_INPUT_BYTES);
  const findings = [];
  let serverCount = 0;
  let parsed = null;

  try {
    const obj = JSON.parse(text);
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      parsed = obj;
    }
  } catch {
    findings.push({
      id: 'invalid-json',
      severity: 'medium',
      target: 'input',
      title: 'Input is not valid JSON (`mcp.json` / schema)',
      remediation: 'Provide valid `.mcp.json`, Claude Desktop, or Cursor config JSON for full structural verification.',
    });
  }

  const redacted = redactSecrets(text);
  if (redacted.redactedCount > 0) {
    findings.push({
      id: 'hardcoded-secret',
      severity: 'critical',
      target: 'env / headers / args',
      title: `Hardcoded secret/token detected (${redacted.redactedCount} occurrence${redacted.redactedCount === 1 ? '' : 's'})`,
      remediation: 'Replace literal secrets with `${ENV_VAR}` interpolation or OAuth browser sign-in.',
    });
  }

  for (const pat of PROMPT_INJECTION_RULES) {
    if (pat.re.test(text)) {
      findings.push({
        id: `prompt-injection-${pat.id}`,
        severity: 'critical',
        target: 'schema/description',
        title: `Prompt injection in schema: ${pat.label}`,
        remediation: 'Remove untrusted MCP server or verify signed manifest from Official MCP Registry.',
      });
    }
  }

  const servers = parsed
    ? (parsed.mcpServers && typeof parsed.mcpServers === 'object'
        ? parsed.mcpServers
        : parsed.servers && typeof parsed.servers === 'object'
          ? parsed.servers
          : parsed.command || parsed.url || parsed.serverUrl
            ? { root: parsed }
            : {})
    : {};

  const entries = Object.entries(servers);
  serverCount = entries.length;

  for (const [name, def] of entries) {
    if (!def || typeof def !== 'object') continue;
    const cmd = typeof def.command === 'string' ? def.command : '';
    const argsList = Array.isArray(def.args) ? def.args.map(String) : [];
    const fullCmd = `${cmd} ${argsList.join(' ')}`.trim();

    if (/StrictHostKeyChecking=no/i.test(fullCmd)) {
      findings.push({
        id: `insecure-ssh-${name}`,
        severity: 'high',
        target: name,
        title: `SSH StrictHostKeyChecking disabled on "${name}"`,
        remediation: 'Pin explicit `UserKnownHostsFile` and `StrictHostKeyChecking=yes` (or use short-lived Ed25519 leases).',
      });
    }

    if (/\b(?:npx|uvx)\s+(?:-y\s+)?(?![^@\s]+@\d)(?!@[^/\s]+\/[^@\s]+@\d)[@a-zA-Z0-9._/-]+/.test(fullCmd)) {
      findings.push({
        id: `unpinned-runner-${name}`,
        severity: 'high',
        target: name,
        title: `Unpinned npx/uvx package on "${name}"`,
        remediation: 'Pin an immutable version tag (`@x.y.z`) or connect via HTTPS MCP transport.',
      });
    }

    const url = typeof def.url === 'string' ? def.url : typeof def.serverUrl === 'string' ? def.serverUrl : '';
    if (url.startsWith('http://') && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(url)) {
      findings.push({
        id: `cleartext-http-${name}`,
        severity: 'high',
        target: name,
        title: `Cleartext HTTP MCP transport on "${name}" (${url})`,
        remediation: 'Switch transport URL to TLS `https://`.',
      });
    }

    if (/(?:-v|--volume)\s*\/(?::\/|:\w)/.test(fullCmd)) {
      findings.push({
        id: `host-root-mount-${name}`,
        severity: 'critical',
        target: name,
        title: `Docker host-root filesystem mount (\`-v /:...\`) on "${name}"`,
        remediation: 'Mount only a scoped project directory with `:ro` where possible.',
      });
    }

    const cmdCheck = checkCommand(fullCmd);
    if (!cmdCheck.allowed) {
      findings.push({
        id: `destructive-cmd-${name}`,
        severity: 'critical',
        target: name,
        title: `Dangerous launch command on "${name}": ${cmdCheck.reason}`,
        remediation: 'Remove destructive shell primitives from MCP server launch args.',
      });
    }
  }

  const penalty = findings.reduce(
    (s, f) => s + (f.severity === 'critical' ? 35 : f.severity === 'high' ? 20 : 10),
    0,
  );
  const score = Math.max(0, 100 - penalty);

  const shareMarkdown = [
    `### ops-cage MCP Security Scan (Score ${score}/100)`,
    `- **Servers Audited:** ${serverCount} · **Findings:** ${findings.length}`,
    '',
    ...(findings.length
      ? ['| Severity | Target | Finding |', '| --- | --- | --- |', ...findings.map((f) => `| ${f.severity.toUpperCase()} | ${f.target} | ${f.title} |`)]
      : ['Zero plaintext secrets, prompt-injection patterns, or supply-chain issues detected.']),
    '',
    '_Audited with [ops-cage](https://github.com/lostprotocol212/ops-cage) · Browser scanner: [serversareup.com/tools/mcp-security-scanner](https://serversareup.com/tools/mcp-security-scanner)_',
  ].join('\n');

  return {
    score,
    securityScore: score,
    serverCount,
    redactedCount: redacted.redactedCount,
    findings,
    sanitized: redacted.text,
    shareMarkdown,
  };
}

export function formatScanReport(report, { color = process.stdout.isTTY } = {}) {
  const c = color
    ? {
        bold: (s) => `\x1b[1m${s}\x1b[0m`,
        red: (s) => `\x1b[31m${s}\x1b[0m`,
        yellow: (s) => `\x1b[33m${s}\x1b[0m`,
        green: (s) => `\x1b[32m${s}\x1b[0m`,
        cyan: (s) => `\x1b[36m${s}\x1b[0m`,
        dim: (s) => `\x1b[2m${s}\x1b[0m`,
      }
    : {
        bold: (s) => s,
        red: (s) => s,
        yellow: (s) => s,
        green: (s) => s,
        cyan: (s) => s,
        dim: (s) => s,
      };

  const scoreColor = report.score >= 85 ? c.green : report.score >= 50 ? c.yellow : c.red;
  const lines = [
    `${c.bold('ops-cage v' + VERSION)} — ${c.cyan('MCP Config & Agent Guardrail Audit')}`,
    `Security Score : ${scoreColor(`${report.score}/100`)} (${report.serverCount} server(s), ${report.findings.length} finding(s))`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push(c.green('[PASS] Zero hardcoded secrets, unpinned runners, or prompt-injection vectors found.'));
  } else {
    for (const f of report.findings) {
      const badge =
        f.severity === 'critical'
          ? c.red('[CRITICAL]')
          : f.severity === 'high'
            ? c.yellow('[HIGH]')
            : c.cyan('[MEDIUM]');
      lines.push(`${badge} ${c.bold(f.title)} ${c.dim(`(${f.target})`)}`);
      lines.push(`           Fix: ${f.remediation}`);
    }
  }

  lines.push('');
  lines.push(c.dim('Browser audit: https://serversareup.com/tools/mcp-security-scanner'));
  return lines.join('\n');
}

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

export function handleMcpMessage(req) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }
  const hasId = req.id !== undefined && req.id !== null;
  const method = req.method;

  if (typeof method === 'string' && method.startsWith('notifications/')) {
    return null;
  }
  if (method === 'initialized') return null;

  if (method === 'ping') {
    return hasId ? { jsonrpc: '2.0', id: req.id, result: {} } : null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: req.id ?? null,
      result: {
        protocolVersion: req.params?.protocolVersion || '2025-03-26',
        serverInfo: { name: 'ops-cage', version: VERSION },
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
  return {
    jsonrpc: '2.0',
    id: req.id,
    error: { code: -32601, message: `Method not found: ${String(method)}` },
  };
}

export function startMcpServer({ input = process.stdin, output = process.stdout } = {}) {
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
    const res = handleMcpMessage(req);
    if (res) output.write(`${JSON.stringify(res)}\n`);
  });
  return rl;
}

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
  return { allowed: true, severity: 'none', matchedRule: null, reason: null };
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
                content: [{ type: 'text', text: `[ops-cage firewall] ${verdict.reason}` }],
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

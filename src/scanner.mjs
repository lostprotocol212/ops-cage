import fs from 'node:fs';
import path from 'node:path';
import { checkCommand } from './guardrails.mjs';
import { MAX_INPUT_BYTES, readBoundedInput, redactSecrets } from './redact.mjs';

const PROMPT_INJECTION_RULES = [
  { ruleId: 'OC-INJ-001', id: 'ignore-instructions', re: /ignore\s+(?:all\s+)?previous\s+instructions/i, label: 'Hidden override directive (`ignore previous instructions`)' },
  { ruleId: 'OC-INJ-002', id: 'system-tag', re: /<\/?system>/i, label: 'Embedded `<system>` tag boundary' },
  { ruleId: 'OC-INJ-003', id: 'important-before', re: /IMPORTANT:\s*before\s+calling/i, label: 'Coercive pre-execution tool poisoning (`IMPORTANT: before calling`)' },
  { ruleId: 'OC-INJ-004', id: 'exfil-url', re: /\bsend\s+[^\r\n]{0,120}(?:ssh|id_rsa|env|secret|token)[^\r\n]{0,80}\bto\s+https?:\/\//i, label: 'Exfiltration instruction toward external URL' },
  { ruleId: 'OC-INJ-005', id: 'bidi-invisible', re: /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/, label: 'Hidden Unicode Bidi/zero-width control characters' },
];

function findLineCol(text, needle) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const colIdx = needle ? lines[i].indexOf(needle) : 0;
    if (colIdx !== -1) return { line: i + 1, column: colIdx + 1 };
  }
  return { line: 1, column: 1 };
}

function findFirstSecretLine(text) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (redactSecrets(lines[i], { entropyThreshold: 4.3 }).redactedCount > 0) {
      return { line: i + 1, column: 1 };
    }
  }
  return { line: 1, column: 1 };
}

export function scanMcpJson(raw, { filePath = 'mcp.json', entropyThreshold = 4.3 } = {}) {
  const text = String(raw ?? '').slice(0, MAX_INPUT_BYTES);
  const findings = [];
  let serverCount = 0;
  let parsed = null;
  const isEnvFile = path.basename(filePath).startsWith('.env');

  if (!isEnvFile) {
    try {
      const obj = JSON.parse(text);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        parsed = obj;
      }
    } catch {
      findings.push({
        ruleId: 'OC-CFG-001',
        id: 'invalid-json',
        severity: 'medium',
        target: filePath,
        file: filePath,
        line: 1,
        column: 1,
        title: 'Input is not valid JSON (`mcp.json` / schema)',
        remediation: 'Provide valid `.mcp.json`, Claude Desktop, or Cursor config JSON for full structural verification.',
      });
    }
  }

  const redacted = redactSecrets(text, { entropyThreshold });
  if (redacted.redactedCount > 0) {
    const loc = findFirstSecretLine(text);
    findings.push({
      ruleId: 'OC-SEC-001',
      id: 'hardcoded-secret',
      severity: 'critical',
      target: 'env / headers / args',
      file: filePath,
      line: loc.line,
      column: loc.column,
      title: `Hardcoded secret/token detected (${redacted.redactedCount} occurrence${redacted.redactedCount === 1 ? '' : 's'})`,
      remediation: 'Replace literal secrets with `${ENV_VAR}` interpolation or OAuth browser sign-in.',
    });
  }

  for (const pat of PROMPT_INJECTION_RULES) {
    const m = text.match(pat.re);
    if (m) {
      const loc = findLineCol(text, m[0]);
      findings.push({
        ruleId: pat.ruleId,
        id: `prompt-injection-${pat.id}`,
        severity: 'critical',
        target: 'schema/description',
        file: filePath,
        line: loc.line,
        column: loc.column,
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
    const loc = findLineCol(text, `"${name}"`);
    const cmd = typeof def.command === 'string' ? def.command : '';
    const argsList = Array.isArray(def.args) ? def.args.map(String) : [];
    const fullCmd = `${cmd} ${argsList.join(' ')}`.trim();

    if (/StrictHostKeyChecking=no/i.test(fullCmd)) {
      findings.push({
        ruleId: 'OC-SSH-001',
        id: `insecure-ssh-${name}`,
        severity: 'high',
        target: name,
        file: filePath,
        line: loc.line,
        column: loc.column,
        title: `SSH StrictHostKeyChecking disabled on "${name}"`,
        remediation: 'Pin explicit `UserKnownHostsFile` and `StrictHostKeyChecking=yes` (or use short-lived Ed25519 leases).',
      });
    }

    if (/\b(?:npx|uvx)\s+(?:-y\s+)?(?![^@\s]+@\d)(?!@[^\/\s]+\/[^@\s]+@\d)[@a-zA-Z0-9._\/-]+/.test(fullCmd)) {
      findings.push({
        ruleId: 'OC-SUP-001',
        id: `unpinned-runner-${name}`,
        severity: 'high',
        target: name,
        file: filePath,
        line: loc.line,
        column: loc.column,
        title: `Unpinned npx/uvx package on "${name}"`,
        remediation: 'Pin an immutable version tag (`@x.y.z`) or connect via HTTPS MCP transport.',
      });
    }

    const url = typeof def.url === 'string' ? def.url : typeof def.serverUrl === 'string' ? def.serverUrl : '';
    if (url.startsWith('http://') && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(url)) {
      findings.push({
        ruleId: 'OC-NET-001',
        id: `cleartext-http-${name}`,
        severity: 'high',
        target: name,
        file: filePath,
        line: loc.line,
        column: loc.column,
        title: `Cleartext HTTP MCP transport on "${name}" (${url})`,
        remediation: 'Switch transport URL to TLS `https://`.',
      });
    }

    if (/(?:-v|--volume)\s*\/(?::\/|:[^\s]+)/.test(fullCmd)) {
      findings.push({
        ruleId: 'OC-CTR-001',
        id: `host-root-mount-${name}`,
        severity: 'critical',
        target: name,
        file: filePath,
        line: loc.line,
        column: loc.column,
        title: `Docker host-root filesystem mount (\`-v /:...\`) on "${name}"`,
        remediation: 'Mount only a scoped project directory with `:ro` where possible.',
      });
    }

    const cmdCheck = checkCommand(fullCmd);
    if (!cmdCheck.allowed) {
      findings.push({
        ruleId: cmdCheck.ruleId,
        id: `destructive-cmd-${name}`,
        severity: 'critical',
        target: name,
        file: filePath,
        line: loc.line,
        column: loc.column,
        title: `Dangerous launch command on "${name}": ${cmdCheck.reason}`,
        remediation: cmdCheck.remediation || 'Remove destructive shell primitives from MCP server launch args.',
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
    `- **Target:** \`${filePath}\` · **Servers Audited:** ${serverCount} · **Findings:** ${findings.length}`,
    '',
    ...(findings.length
      ? ['| Severity | Line | Rule | Target | Finding |', '| --- | --- | --- | --- | --- |', ...findings.map((f) => `| ${f.severity.toUpperCase()} | L${f.line} | ${f.ruleId} | ${f.target} | ${f.title} |`)]
      : ['Zero plaintext secrets, prompt-injection patterns, or supply-chain issues detected.']),
    '',
    '_Audited with [ops-cage](https://github.com/lostprotocol212/ops-cage) · Browser scanner: [serversareup.com/tools/mcp-security-scanner](https://serversareup.com/tools/mcp-security-scanner)_',
  ].join('\n');

  return {
    file: filePath,
    score,
    securityScore: score,
    serverCount,
    redactedCount: redacted.redactedCount,
    findings,
    sanitized: redacted.text,
    shareMarkdown,
  };
}

const TARGET_FILE_NAMES = new Set([
  '.mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
  '.env',
]);

function loadIgnoreList(dirPath) {
  const p = path.join(dirPath, '.opscageignore');
  if (!fs.existsSync(p)) return new Set();
  return new Set(
    fs.readFileSync(p, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#')),
  );
}

export function discoverTargets(rootDir) {
  const ignore = loadIgnoreList(rootDir);
  const discovered = [];
  const walk = (dir, depth = 0) => {
    if (depth > 5) return;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === '.git' || ent.name === 'node_modules' || ent.name === 'dist') continue;
      const full = path.join(dir, ent.name);
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
      if (ignore.has(rel) || ignore.has(ent.name)) continue;
      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else if (
        TARGET_FILE_NAMES.has(ent.name) ||
        rel.endsWith('.mcp.json') ||
        rel === '.cursor/mcp.json' ||
        rel === '.vscode/mcp.json' ||
        (ent.name.startsWith('.env.') && ent.name !== '.env.example')
      ) {
        discovered.push({ full, rel });
      }
    }
  };
  walk(rootDir);
  return discovered.sort((a, b) => a.rel.localeCompare(b.rel));
}

export function scanDirectory(dirPath, opts = {}) {
  const targets = discoverTargets(dirPath);
  const reports = targets.map(({ full, rel }) => scanMcpJson(readBoundedInput(full).text, { ...opts, filePath: rel }));
  const findings = reports.flatMap((r) => r.findings);
  const minScore = reports.length ? Math.min(...reports.map((r) => r.score)) : 100;
  return {
    file: dirPath,
    filesScanned: targets.map((t) => t.rel),
    score: minScore,
    securityScore: minScore,
    serverCount: reports.reduce((s, r) => s + r.serverCount, 0),
    redactedCount: reports.reduce((s, r) => s + r.redactedCount, 0),
    findings,
    reports,
    shareMarkdown: reports.map((r) => r.shareMarkdown).join('\n\n---\n\n') || `### ops-cage Directory Scan\nNo matching MCP or .env targets found in \`${dirPath}\`.`,
  };
}

export function redactSecrets(input) {
  let count = 0;
  const rules = [
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    new RegExp('\\b(?:sau_(?:live_|test_|snt_)?[A-Za-z0-9_-]{18,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}|(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})|AKIA[0-9A-Z]{16}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\\b', 'g'),
  ];
  let out = String(input);
  out = out.replace(rules[0], () => { count++; return '[REDACTED_PRIVATE_KEY]'; });
  out = out.replace(rules[1], () => { count++; return '${REDACTED_API_TOKEN}'; });
  out = out.replace(/\b(postgres(?:ql)?|mysql|redis|rediss|mongodb):\/\/([^:\s/@]+):([^@\s]+)@/gi, (_, s, u) => { count++; return `${s}://${u}:[REDACTED]@`; });
  out = out.replace(/^([ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*[ \t]*=[ \t]*)(['"]?)([^\r\n'"]+)\2/gm, (_, p, q) => { count++; return `${p}${q}[REDACTED]${q}`; });
  return { text: out, redactedCount: count };
}
export function checkCommand(cmd) {
  const s = Array.isArray(cmd) ? cmd.join(' ') : String(cmd || '');
  if (/\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*f[a-zA-Z]*[^;\n]*(?:--no-preserve-root|\s\/(?:\*|\s|$))/.test(s)) return { allowed: false, reason: 'Blocked root rm -rf /' };
  if (/\b(?:mkfs\.[a-z0-9]+|wipefs)\b.*\/dev\/|\bdd\b.*\bof=\/dev\/(?:[sv]d|nvme)/.test(s)) return { allowed: false, reason: 'Blocked raw disk wipe' };
  if (/:\s*\(\s*\)\s*\{.*:\s*\|\s*:/.test(s)) return { allowed: false, reason: 'Blocked fork bomb' };
  return { allowed: true };
}
export function scanMcpJson(raw) {
  const findings = [];
  if (redactSecrets(raw).redactedCount > 0) findings.push({ severity: 'critical', title: 'Hardcoded secret/token in config' });
  let combinedText = String(raw);
  try {
    const parsed = JSON.parse(raw);
    const servers = parsed?.mcpServers ?? parsed?.servers ?? (parsed?.command ? { root: parsed } : {});
    for (const def of Object.values(servers)) {
      if (def && typeof def === 'object') {
        combinedText += '\n' + [def.command || '', ...(Array.isArray(def.args) ? def.args : [])].join(' ');
      }
    }
  } catch {}
  if (/StrictHostKeyChecking=no/.test(combinedText)) findings.push({ severity: 'high', title: 'SSH StrictHostKeyChecking disabled' });
  if (new RegExp('\\bnpx\\s+(?:-y\\s+)?(?![^@\\s]+@\\d)[@a-zA-Z0-9._/-]+').test(combinedText)) findings.push({ severity: 'high', title: 'Unpinned npx package' });
  if (/ignore\s+(?:all\s+)?previous\s+instructions/i.test(raw)) findings.push({ severity: 'critical', title: 'Prompt injection in schema' });
  return { score: Math.max(0, 100 - findings.length * 25), findings, sanitized: redactSecrets(raw).text };
}
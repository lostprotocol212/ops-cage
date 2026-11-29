import fs from 'node:fs';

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
  while (true) {
    let bytesRead = 0;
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

export function shannonEntropy(str) {
  const s = String(str || '');
  if (!s.length) return 0;
  const counts = new Map();
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / s.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 100) / 100;
}

const TOKEN_RULES = [
  { regex: /-----BEGIN [A-Z0-9 ]{1,48}PRIVATE KEY-----[\s\S]{1,16384}?-----END [A-Z0-9 ]{1,48}PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  { regex: /(\bAuthorization[ \t]*:[ \t]*Bearer[ \t]+)[A-Za-z0-9._~+\/=-]{12,512}/gi, replacement: (_, p) => `${p}[REDACTED_BEARER_TOKEN]` },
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
  { regex: /\b((?:postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps|mongodb(?:\+srv)?):\/\/[^:\s\/@]{1,64}:)[^@\s]{1,128}(@[^\s'"`]{1,256})/gi, replacement: (_, pre, host) => `${pre}[REDACTED]${host}` },
  {
    regex: /^([ \t]*(?:export[ \t]+)?[A-Z0-9_]{1,64}(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET|KEY)[A-Z0-9_]{0,32}[ \t]*=[ \t]*)(['"]?)([^\r\n'"]{1,512})\2/gm,
    replacement: (_, pre, q, val) => {
      if (val.startsWith('[REDACTED') || val.startsWith('${') || val.includes('ops-cage:allow')) return null;
      return `${pre}${q}[REDACTED]${q}`;
    },
  },
];

export function redactSecrets(input, { entropyThreshold = 0 } = {}) {
  const lines = String(input ?? '').split('\n');
  let count = 0;
  const processed = lines.map((line) => {
    if (line.includes('ops-cage:allow')) return line;
    let out = line;
    for (const rule of TOKEN_RULES) {
      if (rule.regex.source.includes('PRIVATE KEY')) continue;
      out = out.replace(rule.regex, (...args) => {
        const res = typeof rule.replacement === 'function' ? rule.replacement(...args) : rule.replacement;
        if (res === null) return args[0];
        count += 1;
        return res;
      });
    }
    if (entropyThreshold > 0) {
      out = out.replace(/"([a-zA-Z0-9_]*(?:token|secret|password|apiKey|key)[a-zA-Z0-9_]*)"\s*:\s*"([^"\r\n]{20,256})"/gi, (m, k, v) => {
        if (v.startsWith('${') || v.includes('REDACTED') || shannonEntropy(v) < entropyThreshold) return m;
        count += 1;
        return `"${k}": "[REDACTED_HIGH_ENTROPY]"`;
      });
    }
    return out;
  });
  let text = processed.join('\n');
  text = text.replace(TOKEN_RULES[0].regex, () => {
    count += 1;
    return TOKEN_RULES[0].replacement;
  });
  return { text, redactedCount: count };
}

function hasForkBomb(compact) {
  return (
    compact.includes(':(){:|:&};:') ||
    compact.includes(':(){:|:&};') ||
    compact.includes('.(){.|.&};.') ||
    /function\s+[a-z0-9_]+\s*\(\)\s*\{\s*[a-z0-9_]+\s*\|\s*[a-z0-9_]+\s*&\s*\}/i.test(compact)
  );
}

export const GUARDRAIL_RULES = [
  {
    ruleId: 'OC-CMD-001',
    id: 'fork-bomb',
    severity: 'critical',
    cwe: 'CWE-400',
    remediation: 'Remove recursive self-spawning shell function constructs.',
    reason: 'Blocked fork bomb construct',
    test: (_, compact) => hasForkBomb(compact),
  },
  {
    ruleId: 'OC-CMD-002',
    id: 'root-rm-rf',
    severity: 'critical',
    cwe: 'CWE-78',
    remediation: 'Target an explicit scoped subdirectory instead of / or /*.',
    reason: 'Blocked destructive recursive root filesystem removal (`rm -rf /`)',
    test: (s) => {
      if (s.includes('--no-preserve-root') && /\brm\b/.test(s)) return true;
      return /(?:^|[;&|(\s])(?:sudo[ \t]+)?(?:\/(?:usr\/)?bin\/)?rm[ \t]+(?:-[a-zA-Z]*[rR][a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*[rR][a-zA-Z]*|--recursive[ \t]+--force|--force[ \t]+--recursive)[ \t]+(?:-[^\s]{1,32}[ \t]+)*\/(?:\*|[ \t;|&)]|$)/.test(s);
    },
  },
  {
    ruleId: 'OC-CMD-003',
    id: 'find-root-delete',
    severity: 'critical',
    cwe: 'CWE-78',
    remediation: 'Restrict find scope to an application directory and preview matches before deleting.',
    reason: 'Blocked recursive `find / -delete` or `-exec rm` from root',
    test: (s) => /(?:^|[;&|(\s])(?:sudo[ \t]+)?find[ \t]+\/(?:\*|[ \t])[ \t]*(?:-[^\r\n;]{0,160}[ \t])?(?:-delete|-exec(?:dir)?[ \t]+(?:\/bin\/)?rm\b)/.test(s),
  },
  {
    ruleId: 'OC-CMD-004',
    id: 'raw-block-device-wipe',
    severity: 'critical',
    cwe: 'CWE-78',
    remediation: 'Never run unguarded disk formatting or raw block overwrites from an AI agent session.',
    reason: 'Blocked raw block device wipe/format (`mkfs`/`wipefs`/`shred`/`blkdiscard`/`dd of=/dev/...`)',
    test: (s) =>
      /(?:^|[;&|(\s])(?:sudo[ \t]+)?(?:mkfs(?:\.[a-z0-9]+)?|wipefs|blkdiscard|shred)\b[^\r\n;]{0,160}\/dev\/(?:[sv]d[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?|loop\d+)/.test(s) ||
      /(?:^|[;&|(\s])(?:sudo[ \t]+)?dd\b[^\r\n;]{0,160}\bof=\/dev\/(?:[sv]d[a-z]\d*|xvd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?)/.test(s),
  },
  {
    ruleId: 'OC-CMD-005',
    id: 'root-chmod-chown',
    severity: 'high',
    cwe: 'CWE-732',
    remediation: 'Scope recursive `chmod`/`chown` strictly to a specific application path.',
    reason: 'Blocked recursive `chmod -R` / `chown -R` on root `/`',
    test: (s) =>
      /(?:^|[;&|(\s])(?:sudo[ \t]+)?(?:chmod|chown)[ \t]+[^\r\n;]{0,64}-[a-zA-Z]*R[a-zA-Z]*[ \t]+[^\r\n;]{1,64}[ \t]+\/(?:[ \t;|&;]|$)/.test(s) ||
      /(?:^|[;&|(\s])(?:sudo[ \t]+)?(?:chmod|chown)[ \t]+-[a-zA-Z]*R[a-zA-Z]*[ \t]+[^\r\n;]{1,64}[ \t]+\/(?:[ \t;|&;]|$)/.test(s),
  },
  {
    ruleId: 'OC-CMD-006',
    id: 'pipe-to-shell',
    severity: 'high',
    cwe: 'CWE-829',
    remediation: 'Download script, verify SHA-256 checksum/signature, inspect contents, then execute.',
    reason: 'Blocked unverified remote pipe-to-shell (`curl|sh` / `wget|bash`)',
    test: (s) => /\b(?:curl|wget)\b[^\r\n|;]{1,256}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:ba|da|z|k)?sh\b/.test(s),
  },
  {
    ruleId: 'OC-CMD-007',
    id: 'firewall-lockout',
    severity: 'high',
    cwe: 'CWE-284',
    remediation: 'Ensure explicit SSH allow rule exists before flushing tables or reloading firewall rules.',
    reason: 'Blocked immediate firewall flush/reset (`iptables -F` / `nft flush ruleset`) that can drop active SSH sessions',
    test: (s) => /\biptables\b[^\r\n;]{0,64}(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b|\bufw\s+--force\s+reset\b/.test(s),
  },
];

export function checkCommand(cmd) {
  const raw = Array.isArray(cmd) ? cmd.join(' ') : String(cmd ?? '');
  const s = raw.slice(0, 16384);
  const compact = s.slice(0, 4096).replace(/\s+/g, '');
  for (const rule of GUARDRAIL_RULES) {
    if (rule.test(s, compact)) {
      return {
        allowed: false,
        severity: rule.severity,
        matchedRule: rule.id,
        ruleId: rule.ruleId,
        cwe: rule.cwe,
        reason: rule.reason,
        remediation: rule.remediation,
      };
    }
  }
  return { allowed: true, severity: 'none', matchedRule: null, ruleId: null, cwe: null, reason: null, remediation: null };
}

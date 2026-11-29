const SEVERITY_MAP = {
  critical: { level: 'error', score: '9.3' },
  high: { level: 'error', score: '7.5' },
  medium: { level: 'warning', score: '5.0' },
  low: { level: 'note', score: '2.5' },
};

export function toSarif(report, { version = '1.2.0' } = {}) {
  const rulesMap = new Map();
  const findings = Array.isArray(report?.findings) ? report.findings : [];

  for (const f of findings) {
    const id = f.ruleId || f.id || 'OC-000';
    if (!rulesMap.has(id)) {
      const meta = SEVERITY_MAP[f.severity] || SEVERITY_MAP.medium;
      rulesMap.set(id, {
        id,
        name: f.id || id,
        shortDescription: { text: f.title },
        fullDescription: { text: `${f.title}. Remediation: ${f.remediation}` },
        properties: { 'security-severity': meta.score },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ops-cage',
            version,
            informationUri: 'https://github.com/lostprotocol212/ops-cage',
            rules: [...rulesMap.values()],
          },
        },
        results: findings.map((f) => {
          const meta = SEVERITY_MAP[f.severity] || SEVERITY_MAP.medium;
          return {
            ruleId: f.ruleId || f.id || 'OC-000',
            level: meta.level,
            message: { text: `${f.title} — ${f.remediation}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: String(f.file || report.file || 'mcp.json').replace(/\\/g, '/') },
                  region: { startLine: Math.max(1, Number(f.line) || 1), startColumn: Math.max(1, Number(f.column) || 1) },
                },
              },
            ],
          };
        }),
      },
    ],
  };
}

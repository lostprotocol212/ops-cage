import { createStyler, shouldUseColor } from './ansi.mjs';

export const VERSION = '1.2.0';
export { shouldUseColor, createStyler } from './ansi.mjs';
export { MAX_INPUT_BYTES, MAX_LINE_BYTES, readBoundedInput, shannonEntropy, redactSecrets } from './redact.mjs';
export { GUARDRAIL_RULES, checkCommand } from './guardrails.mjs';
export { discoverTargets, scanDirectory, scanMcpJson } from './scanner.mjs';
export { toSarif } from './sarif.mjs';
export { runMcpProxy } from './proxy.mjs';
export { MCP_TOOLS, handleMcpMessage, startMcpServer } from './mcp.mjs';
export { generateCompletion } from './completions.mjs';

export function formatScanReport(report, { color } = {}) {
  const c = createStyler(color ?? shouldUseColor());
  const scoreColor = report.score >= 85 ? c.green : report.score >= 50 ? c.yellow : c.red;
  const targetLabel = Array.isArray(report.filesScanned)
    ? `${report.file} (${report.filesScanned.length} file(s))`
    : (report.file || 'stdin');

  const lines = [
    `${c.bold('ops-cage v' + VERSION)} — ${c.cyan('MCP Security Scanner & Agent Firewall')}`,
    `Target         : ${targetLabel}`,
    `Security Score : ${scoreColor(`${report.score}/100`)} (${report.serverCount} server(s), ${report.findings.length} finding(s))`,
    '',
  ];

  if (!report.findings.length) {
    lines.push(c.green('[PASS] Zero hardcoded secrets, unpinned runners, or prompt-injection vectors found.'));
  } else {
    for (const f of report.findings) {
      const badge = f.severity === 'critical' ? c.red('[CRITICAL]') : f.severity === 'high' ? c.yellow('[HIGH]') : c.cyan('[MEDIUM]');
      lines.push(`${badge} ${c.bold(`${f.ruleId || ''} ${f.title}`.trim())} ${c.dim(`(${f.file || f.target}:L${f.line || 1})`)}`);
      lines.push(`           Fix: ${f.remediation}`);
    }
  }

  lines.push('');
  lines.push(c.dim('Browser audit: https://serversareup.com/tools/mcp-security-scanner'));
  return lines.join('\n');
}

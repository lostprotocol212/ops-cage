#!/usr/bin/env node
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import {
  VERSION,
  checkCommand,
  formatScanReport,
  generateCompletion,
  readBoundedInput,
  redactSecrets,
  runMcpProxy,
  scanDirectory,
  scanMcpJson,
  shouldUseColor,
  startMcpServer,
  toSarif,
} from '../src/index.mjs';

const args = process.argv.slice(2);
const SEV_RANK = { critical: 3, high: 2, medium: 1, none: 0 };

function readOpt(list, flag) {
  const idx = list.indexOf(flag);
  if (idx !== -1 && list[idx + 1] && !list[idx + 1].startsWith('-')) return list[idx + 1];
  return undefined;
}

function shouldFail(findings, threshold = 'high') {
  const min = SEV_RANK[String(threshold).toLowerCase()] ?? 2;
  if (min === 0) return false;
  return findings.some((f) => (SEV_RANK[f.severity] ?? 0) >= min);
}

function printHelp() {
  console.log(`ops-cage v${VERSION} — Secret redactor, shell guardrail, SARIF scanner & MCP firewall proxy

Usage:
  ops-cage scan [file|dir] [options]       Audit MCP config, .env, or directory tree
  ops-cage redact [file]                   Scrub secrets from file or piped stdin
  ops-cage guard "<command>"               Exit 1 if destructive/unsafe shell construct
  ops-cage exec [--redact] -- <cmd> [...]  Guarded command runner
  ops-cage proxy -- <mcp-server> [...]     Transparent stdio MCP firewall proxy
  ops-cage completion <bash|zsh|fish|pwsh> Print shell completion script
  ops-cage --mcp                           Start zero-dependency stdio MCP server

Options:
  --json                 Emit structured JSON report
  --sarif                Emit schema-valid SARIF 2.1.0 for GitHub Code Scanning
  --share                Emit Markdown table summary
  --sanitize             Output redacted config text
  --fail-on <level>      critical | high | medium | none (default: high)
  --no-color             Disable ANSI color (also honors NO_COLOR)
  --quiet, -q            Suppress human summary on clean pass
  --version, -v          Print version
  --help, -h             Show this help`);
}

if (args.includes('--version') || args.includes('-v')) {
  console.log(VERSION);
  process.exit(0);
}

if (args.includes('--help') || args.includes('-h')) {
  printHelp();
  process.exit(0);
}

if (args.includes('--mcp')) {
  startMcpServer({ version: VERSION });
} else {
  const dashIdx = args.indexOf('--');
  const head = dashIdx === -1 ? args : args.slice(0, dashIdx);
  const tail = dashIdx === -1 ? [] : args.slice(dashIdx + 1);
  const failOn = readOpt(head, '--fail-on') || 'high';
  const noColor = head.includes('--no-color');
  const quiet = head.includes('--quiet') || head.includes('-q');
  const jsonOut = head.includes('--json');
  const sarifOut = head.includes('--sarif');
  const shareOut = head.includes('--share') || head.includes('--markdown');
  const sanitizeOut = head.includes('--sanitize');

  const skipIdx = new Set();
  const failOpt = readOpt(head, '--fail-on');
  if (failOpt) {
    skipIdx.add(head.indexOf('--fail-on'));
    skipIdx.add(head.indexOf('--fail-on') + 1);
  }
  const positionals = head.filter((a, i) => !skipIdx.has(i) && !a.startsWith('-'));
  const sub = positionals[0];

  if (sub === 'completion') {
    const shell = positionals[1];
    if (!shell) {
      console.error('Usage: ops-cage completion <bash|zsh|fish|pwsh>');
      process.exit(2);
    }
    try {
      process.stdout.write(generateCompletion(shell));
    } catch (err) {
      console.error(err.message);
      process.exit(2);
    }
  } else if (sub === 'proxy') {
    if (!tail.length) {
      console.error('Usage: ops-cage proxy -- <mcp-server-cmd> [args...]');
      process.exit(2);
    }
    const child = runMcpProxy(tail[0], tail.slice(1));
    child.on('exit', (code) => process.exit(code ?? 0));
  } else if (sub === 'guard') {
    const fullCmd = [...positionals.slice(1), ...tail].join(' ');
    if (!fullCmd) {
      console.error('Usage: ops-cage guard "<command>"');
      process.exit(2);
    }
    const verdict = checkCommand(fullCmd);
    if (jsonOut) console.log(JSON.stringify(verdict, null, 2));
    else if (!quiet || !verdict.allowed) console.log(verdict.allowed ? '[ALLOW] Command passed ops-cage guardrails.' : `[BLOCKED ${verdict.ruleId}] ${verdict.reason}`);
    process.exit(verdict.allowed ? 0 : 1);
  } else if (sub === 'exec') {
    if (!tail.length) {
      console.error('Usage: ops-cage exec [--redact] -- <cmd> [args...]');
      process.exit(2);
    }
    const verdict = checkCommand(tail);
    if (!verdict.allowed) {
      console.error(`[ops-cage ${verdict.ruleId}] ${verdict.reason}`);
      process.exit(1);
    }
    const res = spawnSync(tail[0], tail.slice(1), { encoding: 'utf8', shell: false, windowsHide: true });
    const scrub = head.includes('--redact');
    if (res.stdout) process.stdout.write(scrub ? redactSecrets(res.stdout).text : res.stdout);
    if (res.stderr) process.stderr.write(scrub ? redactSecrets(res.stderr).text : res.stderr);
    process.exit(res.status ?? 1);
  } else if (sub === 'redact') {
    const file = positionals[1];
    if (!file && process.stdin.isTTY) {
      printHelp();
      process.exit(0);
    }
    const { text } = readBoundedInput(file);
    process.stdout.write(redactSecrets(text, { entropyThreshold: 4.3 }).text);
  } else {
    const target = sub === 'scan' ? positionals[1] : sub;
    if (!target && process.stdin.isTTY) {
      printHelp();
      process.exit(0);
    }
    let report;
    if (target && fs.existsSync(target) && fs.statSync(target).isDirectory()) {
      report = scanDirectory(target);
    } else {
      const { text } = readBoundedInput(target);
      report = scanMcpJson(text, { filePath: target || 'stdin' });
    }
    if (sanitizeOut && report.sanitized !== undefined) {
      process.stdout.write(report.sanitized);
    } else if (sarifOut) {
      console.log(JSON.stringify(toSarif(report, { version: VERSION }), null, 2));
    } else if (jsonOut) {
      console.log(JSON.stringify(report, null, 2));
    } else if (shareOut) {
      console.log(report.shareMarkdown);
    } else if (!quiet || report.findings.length > 0) {
      console.log(formatScanReport(report, { color: shouldUseColor({ noColor }) }));
    }
    if (shouldFail(report.findings, failOn)) {
      process.exitCode = 1;
    }
  }
}

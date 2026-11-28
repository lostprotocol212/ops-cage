#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import {
  VERSION,
  checkCommand,
  formatScanReport,
  readBoundedInput,
  redactSecrets,
  runMcpProxy,
  scanMcpJson,
  startMcpServer,
} from '../src/index.mjs';

const args = process.argv.slice(2);

function printHelp() {
  console.log(`ops-cage v${VERSION} — Secret redactor, shell guardrail & MCP firewall proxy

Usage:
  ops-cage scan [mcp.json] [--json|--share|--sanitize]   Audit MCP config (or stdin)
  ops-cage redact [file]                                 Scrub secrets from file/stdin
  ops-cage guard "<command>"                             Exit 126 if destructive/unsafe
  ops-cage exec [--redact] -- <cmd> [args...]            Guarded command runner
  ops-cage proxy -- <mcp-server-cmd> [args...]           Transparent stdio MCP firewall
  ops-cage --mcp                                         Run ops-cage as stdio MCP server

Options:
  --json                 Emit structured JSON report
  --share                Emit Markdown table summary
  --sanitize             Output sanitized config text with secrets redacted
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
  startMcpServer();
} else {
  const dashIdx = args.indexOf('--');
  const head = dashIdx === -1 ? args : args.slice(0, dashIdx);
  const tail = dashIdx === -1 ? [] : args.slice(dashIdx + 1);
  const sub = head.find((a) => !a.startsWith('-'));
  const jsonOut = head.includes('--json');
  const shareOut = head.includes('--share') || head.includes('--markdown');
  const sanitizeOut = head.includes('--sanitize');

  if (sub === 'proxy') {
    if (!tail.length) {
      console.error('Usage: ops-cage proxy -- <mcp-server-cmd> [args...]');
      process.exit(2);
    }
    const child = runMcpProxy(tail[0], tail.slice(1));
    child.on('exit', (code) => process.exit(code ?? 0));
  } else if (sub === 'guard') {
    const cmdTokens = head.filter((a) => a !== 'guard' && !a.startsWith('-'));
    const fullCmd = [...cmdTokens, ...tail].join(' ');
    if (!fullCmd) {
      console.error('Usage: ops-cage guard "<command>"');
      process.exit(2);
    }
    const verdict = checkCommand(fullCmd);
    if (jsonOut) console.log(JSON.stringify(verdict, null, 2));
    else console.log(verdict.allowed ? '[ALLOW] Command passed ops-cage guardrails.' : `[BLOCKED] ${verdict.reason}`);
    process.exit(verdict.allowed ? 0 : 126);
  } else if (sub === 'exec') {
    if (!tail.length) {
      console.error('Usage: ops-cage exec [--redact] -- <cmd> [args...]');
      process.exit(2);
    }
    const verdict = checkCommand(tail);
    if (!verdict.allowed) {
      console.error(`[ops-cage] ${verdict.reason}`);
      process.exit(126);
    }
    const res = spawnSync(tail[0], tail.slice(1), { encoding: 'utf8', shell: false, windowsHide: true });
    const scrub = head.includes('--redact');
    if (res.stdout) process.stdout.write(scrub ? redactSecrets(res.stdout).text : res.stdout);
    if (res.stderr) process.stderr.write(scrub ? redactSecrets(res.stderr).text : res.stderr);
    process.exit(res.status ?? 1);
  } else if (sub === 'redact') {
    const file = head.filter((a) => a !== 'redact' && !a.startsWith('-'))[0];
    if (!file && process.stdin.isTTY) {
      printHelp();
      process.exit(0);
    }
    const { text } = readBoundedInput(file);
    process.stdout.write(redactSecrets(text).text);
  } else {
    const file = sub === 'scan'
      ? head.filter((a) => a !== 'scan' && !a.startsWith('-'))[0]
      : head.find((a) => !a.startsWith('-'));

    if (!file && process.stdin.isTTY) {
      printHelp();
      process.exit(0);
    }

    const { text } = readBoundedInput(file);
    const report = scanMcpJson(text);
    if (sanitizeOut) {
      process.stdout.write(report.sanitized);
    } else if (jsonOut) {
      console.log(JSON.stringify(report, null, 2));
    } else if (shareOut) {
      console.log(report.shareMarkdown);
    } else {
      console.log(formatScanReport(report));
    }
    if (report.findings.some((f) => f.severity === 'critical')) {
      process.exitCode = 1;
    }
  }
}

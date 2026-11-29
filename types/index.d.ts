export declare const VERSION: string;
export declare const MAX_INPUT_BYTES: number;
export declare const MAX_LINE_BYTES: number;

export interface RedactResult {
  text: string;
  redactedCount: number;
}

export interface CommandVerdict {
  allowed: boolean;
  severity: 'critical' | 'high' | 'none';
  matchedRule: string | null;
  ruleId: string | null;
  cwe: string | null;
  reason: string | null;
  remediation: string | null;
}

export interface ScanFinding {
  ruleId: string;
  id: string;
  severity: 'critical' | 'high' | 'medium';
  target: string;
  file: string;
  line: number;
  column: number;
  title: string;
  remediation: string;
}

export interface McpScanReport {
  file: string;
  score: number;
  securityScore: number;
  serverCount: number;
  redactedCount: number;
  findings: ScanFinding[];
  sanitized?: string;
  filesScanned?: string[];
  reports?: McpScanReport[];
  shareMarkdown: string;
}

export declare function readBoundedInput(filePath?: string, opts?: { maxBytes?: number }): { text: string; truncated: boolean; bytesRead: number };
export declare function shannonEntropy(str: string): number;
export declare function redactSecrets(input: string, opts?: { entropyThreshold?: number }): RedactResult;
export declare function checkCommand(cmd: string | readonly string[]): CommandVerdict;
export declare function discoverTargets(rootDir: string): Array<{ full: string; rel: string }>;
export declare function scanMcpJson(raw: string, opts?: { filePath?: string; entropyThreshold?: number }): McpScanReport;
export declare function scanDirectory(dirPath: string, opts?: { entropyThreshold?: number }): McpScanReport;
export declare function toSarif(report: McpScanReport, opts?: { version?: string }): Record<string, unknown>;
export declare function formatScanReport(report: McpScanReport, opts?: { color?: boolean }): string;
export declare function handleMcpMessage(req: unknown, opts?: { version?: string }): Record<string, unknown> | null;
export declare function startMcpServer(opts?: { input?: NodeJS.ReadableStream; output?: NodeJS.WritableStream; version?: string }): unknown;
export declare function runMcpProxy(childCommand: string, childArgs?: string[], opts?: { stdin?: NodeJS.ReadableStream; stdout?: NodeJS.WritableStream; stderr?: NodeJS.WritableStream }): unknown;
export declare function generateCompletion(shell: 'bash' | 'zsh' | 'fish' | 'pwsh'): string;

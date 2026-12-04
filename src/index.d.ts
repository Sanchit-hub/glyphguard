// Type definitions for glyphguard

export type Severity = 'high' | 'medium' | 'low';
export type FailOn = Severity | 'none';
export type RuleSetting = Severity | 'off';
export type RuleId =
  | 'GG001' | 'GG002' | 'GG003' | 'GG004' | 'GG005'
  | 'GG006' | 'GG007' | 'GG010' | 'GG011' | 'GG012';

export interface Finding {
  /** Rule ID, e.g. "GG001". */
  rule: RuleId;
  severity: Severity;
  /** File path as given or found while walking folders. */
  file: string;
  /** 1-based line number. */
  line: number;
  /** 1-based column, counted in Unicode code points. */
  column: number;
  message: string;
  /** The line with invisible characters made visible, at most 160 characters. */
  evidence: string;
  /** Present and true when the file is an AI agent instruction file (CLAUDE.md, AGENTS.md, ...). */
  agentFile?: true;
}

export interface Rule {
  id: RuleId;
  name: string;
  severity: Severity;
  description: string;
}

export interface PolicyOptions {
  /** Turn rules off or change their severity. */
  rules?: Partial<Record<RuleId, RuleSetting>> | null;
  /** Honour glyphguard-ignore comments (never for high findings). Default true. */
  inlineIgnore?: boolean;
}

export interface ScanTextOptions extends PolicyOptions {
  /** Name used in findings and to detect agent instruction files. Default "<input>". */
  file?: string;
}

export interface ScanPathsOptions extends PolicyOptions {
  /** Skip files larger than this many bytes. Default 5,000,000. */
  maxSize?: number;
  /** Count unreadable files as skipped instead of throwing. */
  failOnSkip?: boolean;
  /** Gitignore-style globs, or a predicate over forward-slash relative paths. */
  exclude?: string[] | ((relativePath: string) => boolean);
}

export interface ScanPathsResult {
  findings: Finding[];
  filesScanned: number;
  filesSkipped: number;
  filesSkippedForSize: number;
  filesSkippedUnreadable: number;
  filesSkippedUnsafe: number;
  filesExcluded: number;
  skippedFiles: { file: string; reason: string }[];
  /** Findings hidden by glyphguard-ignore comments. */
  suppressed: number;
  /** Findings from rules that were turned off. */
  disabled: number;
  joinersExempted: number;
  invisibleExempted: number;
}

export interface ScanTextResult {
  findings: Finding[];
  suppressed: number;
  disabled: number;
  joinersExempted: number;
  invisibleExempted: number;
}

export interface Config {
  failOn?: FailOn;
  maxSize?: number;
  exclude?: string[];
  rules?: Partial<Record<RuleId, RuleSetting>>;
  inlineIgnore?: boolean;
}

export const DEFAULT_MAX_SIZE: number;
export const CONFIG_FILE_NAME: '.glyphguard.json';
export const RULES: Readonly<Record<RuleId, Rule>>;
export const SEVERITY_RANK: Readonly<Record<FailOn, number>>;

/** Scan a string and return findings. */
export function scanText(text: string, options?: ScanTextOptions): Finding[];
/** Like scanText, with counts of suppressed and exempted characters. */
export function scanTextDetailed(text: string, options?: ScanTextOptions): ScanTextResult;
/** Scan files and folders (recursively; skips .git and node_modules; never follows symlinks). */
export function scanPaths(paths: string | string[], options?: ScanPathsOptions): ScanPathsResult;
/** Remove the characters behind GG001-GG006 findings from files in place. */
export function fixPaths(
  paths: string | string[],
  options?: ScanPathsOptions & { onWarning?: (message: string) => void }
): {
  fixedFiles: { file: string; removedCount: number; byRule: Partial<Record<RuleId, number>> }[];
  skippedFiles: { file: string; reason: string }[];
  filesScanned: number;
  filesSkipped: number;
};
export function summarizeFindings(findings: Finding[]): { high: number; medium: number; low: number; total: number };
/** True when any finding is at or above the given level. */
export function exceedsFailOn(findings: Finding[], failOn?: FailOn): boolean;
export function loadConfigFile(filePath: string): Config;
export function normalizeConfig(raw: unknown, source?: string): Config;
export function compileGlob(pattern: string): (relativePath: string) => boolean;

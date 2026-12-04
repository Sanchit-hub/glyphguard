#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, parse, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  DEFAULT_MAX_SIZE,
  exceedsFailOn,
  fixPaths,
  isPathInsideRoot,
  scanPaths,
  SEVERITY_RANK,
  SKIP_DIRS,
  summarizeFindings,
  verifyPathSafety,
  scanTextDetailed
} from '../src/scan.js';
import { RULES, sanitizeMessageText } from '../src/rules.js';
import { CONFIG_FILE_NAME, loadConfigFile, normalizeRuleSettings, parseRuleList } from '../src/policy.js';

const pkg = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8')
);

const CLEAN_DISCLAIMER =
  'GlyphGuard found no known hidden-text patterns at or above the reported level. This is not proof that the content is safe.';
const FINDINGS_DISCLAIMER =
  'These findings are not a complete list; content without findings is not proven safe.';

const VALID_FORMATS = Object.freeze(
  Object.assign(Object.create(null), {
    text: true,
    json: true,
    sarif: true,
    github: true
  })
);

const SEVERITY_TO_SARIF_LEVEL = Object.freeze(
  Object.assign(Object.create(null), {
    high: 'error',
    medium: 'warning',
    low: 'note'
  })
);

const INFORMATION_URI = 'https://github.com/Sanchit-hub/glyphguard#readme';
const RULES_DOC_URI = 'https://github.com/Sanchit-hub/glyphguard/blob/main/docs/rules.md';

function ruleHelpUri(rule) {
  return `${RULES_DOC_URI}#${rule.id.toLowerCase()}-${rule.name}`;
}

function printHelp() {
  process.stdout.write(
`glyphguard v${pkg.version} - scan files and folders for hidden AI instructions

Usage:
  glyphguard [options] [path...]      (default: the current folder)
  glyphguard [options] -              (read text from standard input)

Output:
  --format <format>      Output format: text (default), json, sarif, or github (Actions annotations)
  --json                 Alias for --format json
  --color, --no-color    Force or disable colored text output (default: auto; respects NO_COLOR)

What to scan:
  --changed <git-ref>    Scan only files changed relative to <git-ref> plus untracked files
  --exclude <glob>       Skip matching files or folders (repeatable), e.g. --exclude "test/fixtures/**"
  --max-size <bytes>     Skip files larger than this (default ${DEFAULT_MAX_SIZE}), reported as skipped
  --stdin-filename <n>   File name to report (and to detect agent files) when reading from "-"

Rules and failing:
  --fail-on <level>      high (default), medium, low, or none: exit 1 if any finding is at or above this level
  --fail-on-skip         Exit 1 if any file is skipped for exceeding --max-size or cannot be read
  --disable <ids>        Turn rules off, e.g. --disable GG011,GG012
  --no-inline-ignore     Ignore glyphguard-ignore comments in scanned files (strict mode)
  --list-rules           List all rules with their default severity and exit

Config:
  --config <file>        Read settings from <file> (default: ${CONFIG_FILE_NAME} in the current folder)
  --no-config            Do not read any config file

Other:
  --fix                  Rewrite files in place to remove characters behind GG001-GG006 findings, then re-scan
  --init                 Create ${CONFIG_FILE_NAME} and a GitHub Actions workflow in the current folder
  --help, -h             Show this help message
  --version, -v          Show version number

Exit codes:
  0  No findings at or above --fail-on level
  1  At least one finding at or above --fail-on level (or skipped file with --fail-on-skip)
  2  Usage error, invalid config, or unreadable path

Docs: https://github.com/Sanchit-hub/glyphguard#readme
`
  );
}

function parseArgs(argv) {
  const opts = {
    format: 'text',
    fix: false,
    changed: null,
    failOn: null,
    failOnSkip: false,
    maxSize: null,
    exclude: [],
    disable: [],
    inlineIgnore: null,
    config: null,
    noConfig: false,
    color: null,
    listRules: false,
    init: false,
    stdinFilename: null,
    help: false,
    version: false,
    paths: []
  };

  function takeValue(arg, name, i) {
    if (arg.includes('=')) return { val: arg.slice(name.length + 1), i };
    return { val: argv[i + 1], i: i + 1 };
  }

  let stopFlags = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (stopFlags) {
      opts.paths.push(arg);
      continue;
    }
    if (arg === '--') {
      stopFlags = true;
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
      continue;
    }
    if (arg === '--version' || arg === '-v') {
      opts.version = true;
      continue;
    }
    if (arg === '--json') {
      opts.format = 'json';
      continue;
    }
    if (arg === '--format' || arg.startsWith('--format=')) {
      const val = arg.includes('=') ? arg.slice('--format='.length) : argv[++i];
      if (!val || !Object.hasOwn(VALID_FORMATS, val)) {
        throw new Error(`Invalid --format value: ${val ?? '(missing)'}. Expected text, json, sarif, or github.`);
      }
      opts.format = val;
      continue;
    }
    if (arg === '--fix') {
      opts.fix = true;
      continue;
    }
    if (arg === '-') {
      opts.paths.push(arg);
      continue;
    }
    if (arg === '--init') {
      opts.init = true;
      continue;
    }
    if (arg === '--list-rules') {
      opts.listRules = true;
      continue;
    }
    if (arg === '--color') {
      opts.color = true;
      continue;
    }
    if (arg === '--no-color') {
      opts.color = false;
      continue;
    }
    if (arg === '--no-config') {
      opts.noConfig = true;
      continue;
    }
    if (arg === '--no-inline-ignore') {
      opts.inlineIgnore = false;
      continue;
    }
    if (arg === '--config' || arg.startsWith('--config=')) {
      const r = takeValue(arg, '--config', i);
      i = r.i;
      if (!r.val) throw new Error('Missing <file> for --config.');
      opts.config = r.val;
      continue;
    }
    if (arg === '--exclude' || arg.startsWith('--exclude=')) {
      const r = takeValue(arg, '--exclude', i);
      i = r.i;
      if (!r.val || r.val.trim() === '') throw new Error('Missing <glob> for --exclude.');
      opts.exclude.push(r.val);
      continue;
    }
    if (arg === '--disable' || arg.startsWith('--disable=')) {
      const r = takeValue(arg, '--disable', i);
      i = r.i;
      opts.disable.push(...parseRuleList(r.val ?? '', '--disable'));
      continue;
    }
    if (arg === '--stdin-filename' || arg.startsWith('--stdin-filename=')) {
      const r = takeValue(arg, '--stdin-filename', i);
      i = r.i;
      if (!r.val) throw new Error('Missing <name> for --stdin-filename.');
      opts.stdinFilename = r.val;
      continue;
    }
    if (arg === '--changed' || arg.startsWith('--changed=')) {
      const val = arg.includes('=') ? arg.slice('--changed='.length) : argv[++i];
      if (val === undefined || val === '') {
        throw new Error('Missing <git-ref> for --changed.');
      }
      if (val.startsWith('-')) {
        throw new Error(`Invalid --changed ref: ${val}. Ref must not start with "-".`);
      }
      if (val.includes('\0')) {
        throw new Error('Invalid --changed ref.');
      }
      opts.changed = val;
      continue;
    }
    if (arg === '--fail-on-skip') {
      opts.failOnSkip = true;
      continue;
    }
    if (arg === '--fail-on' || arg.startsWith('--fail-on=')) {
      const val = arg.includes('=') ? arg.slice('--fail-on='.length) : argv[++i];
      if (!val || !Object.hasOwn(SEVERITY_RANK, val)) {
        throw new Error(`Invalid --fail-on level: ${val ?? '(missing)'}. Expected high, medium, low, or none.`);
      }
      opts.failOn = val;
      continue;
    }
    if (arg === '--max-size' || arg.startsWith('--max-size=')) {
      const raw = arg.includes('=') ? arg.slice('--max-size='.length) : argv[++i];
      if (raw === undefined || !/^\d+$/.test(raw)) {
        throw new Error(`Invalid --max-size value: ${raw ?? '(missing)'}. Expected a non-negative integer.`);
      }
      const parsed = Number(raw);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        throw new Error(`Invalid --max-size value: ${raw}.`);
      }
      opts.maxSize = parsed;
      continue;
    }
    if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    }
    opts.paths.push(arg);
  }

  return opts;
}

function writeJsonPayload(payload) {
  // Escape U+2028/U+2029 too: JSON.stringify leaves them literal, and some consumers treat them as line breaks.
  process.stdout.write(
    JSON.stringify(payload, null, 2).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029') + '\n'
  );
}

function getCommonSarifRoot(paths) {
  const dirs = [];
  for (const p of paths) {
    const abs = resolve(p);
    try {
      const stat = lstatSync(p);
      dirs.push(stat.isDirectory() ? abs : dirname(abs));
    } catch {
      dirs.push(dirname(abs));
    }
  }
  if (dirs.length === 0) return process.cwd();
  if (dirs.length === 1) return dirs[0];

  const rootPrefix = parse(dirs[0]).root;
  if (dirs.some((d) => parse(d).root !== rootPrefix)) {
    return null;
  }
  const splitDirs = dirs.map((d) => d.slice(rootPrefix.length).split(sep).filter(Boolean));
  let commonLen = splitDirs[0].length;
  for (let i = 1; i < splitDirs.length; i++) {
    const cur = splitDirs[i];
    commonLen = Math.min(commonLen, cur.length);
    for (let j = 0; j < commonLen; j++) {
      if (splitDirs[0][j] !== cur[j]) {
        commonLen = j;
        break;
      }
    }
  }
  return join(rootPrefix, ...splitDirs[0].slice(0, commonLen));
}

function toSarifUri(filePath, sarifRoot) {
  const absFile = resolve(filePath);
  const rel = sarifRoot ? relative(sarifRoot, absFile) : absFile;
  const normalized = (rel || basename(absFile)).split(sep).join('/');
  return normalized;
}

function buildSarifReport(findings, rootPaths) {
  const sarifRoot = getCommonSarifRoot(rootPaths);
  const rules = Object.values(RULES).map((rule) => ({
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.description },
    helpUri: ruleHelpUri(rule),
    defaultConfiguration: {
      level: SEVERITY_TO_SARIF_LEVEL[rule.severity] || 'warning'
    }
  }));

  const results = findings.map((f) => ({
    ruleId: f.rule,
    level: SEVERITY_TO_SARIF_LEVEL[f.severity] || 'warning',
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: toSarifUri(f.file, sarifRoot)
          },
          region: {
            startLine: f.line,
            startColumn: f.column
          }
        }
      }
    ]
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'GlyphGuard',
            version: pkg.version,
            informationUri: INFORMATION_URI,
            rules
          }
        },
        columnKind: 'unicodeCodePoints',
        results
      }
    ]
  };
}

function runGit(args, cwd) {
  return execFileSync('git', args, {
    cwd,
    stdio: ['ignore', 'pipe', 'pipe']
  });
}

const SKIP_DIRS_BUFS = Array.from(SKIP_DIRS, (d) => Buffer.from(d, 'utf8'));
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function splitBufferOnByte(buf, byteVal) {
  const parts = [];
  let start = 0;
  while (start < buf.length) {
    const idx = buf.indexOf(byteVal, start);
    const end = idx === -1 ? buf.length : idx;
    if (end > start) {
      parts.push(buf.subarray(start, end));
    }
    if (idx === -1) break;
    start = idx + 1;
  }
  return parts;
}

function isSkipDirSegment(segBuf) {
  return SKIP_DIRS_BUFS.some((b) => segBuf.equals(b));
}

function formatRawPathForDisplay(buf) {
  try {
    return UTF8_FATAL_DECODER.decode(buf);
  } catch {
    let out = '';
    let i = 0;
    while (i < buf.length) {
      const b = buf[i];
      if (b < 0x80) {
        out += String.fromCharCode(b);
        i++;
        continue;
      }
      let matched = false;
      for (const len of [2, 3, 4]) {
        if (i + len <= buf.length) {
          try {
            out += UTF8_FATAL_DECODER.decode(buf.subarray(i, i + len));
            i += len;
            matched = true;
            break;
          } catch {}
        }
      }
      if (!matched) {
        out += `\\x${b.toString(16).toUpperCase().padStart(2, '0')}`;
        i++;
      }
    }
    return out;
  }
}

function buildBufferPath(baseStr, segBufs) {
  const sepBuf = Buffer.from(sep, 'utf8');
  const chunks = [];
  if (baseStr && baseStr !== '.' && baseStr !== `.${sep}`) {
    let baseBuf = Buffer.from(baseStr, 'utf8');
    while (baseBuf.length > sepBuf.length && baseBuf[baseBuf.length - 1] === sepBuf[0]) {
      baseBuf = baseBuf.subarray(0, baseBuf.length - 1);
    }
    chunks.push(baseBuf);
  }
  for (const segBuf of segBufs) {
    if (chunks.length > 0 && chunks[chunks.length - 1][chunks[chunks.length - 1].length - 1] !== sepBuf[0]) {
      chunks.push(sepBuf);
    }
    chunks.push(segBuf);
  }
  return Buffer.concat(chunks);
}

function findRepoLexicalRoot(absTarget, repoReal) {
  let cur = absTarget;
  const suffixParts = [];
  while (true) {
    let curReal = null;
    try {
      curReal = realpathSync(cur);
    } catch {
      return null;
    }
    if (curReal === repoReal) {
      try {
        if (lstatSync(cur).isSymbolicLink()) {
          return null;
        }
      } catch {
        return null;
      }
      const targetParts = suffixParts.reverse();
      let check = cur;
      for (const part of targetParts) {
        check = join(check, part);
        try {
          if (lstatSync(check).isSymbolicLink()) {
            return null;
          }
        } catch {
          return null;
        }
      }
      return { repoLexical: cur, targetParts };
    }
    const parent = dirname(cur);
    if (parent === cur) return null;
    suffixParts.push(basename(cur));
    cur = parent;
  }
}

function resolveChangedPaths(targetPaths, ref) {
  const selected = [];
  const skippedFiles = [];
  const seenReal = new Set();
  const seenSkipped = new Set();
  const repoCache = new Map();
  let filesSkipped = 0;
  let filesSkippedUnsafe = 0;

  function recordSkip(key, file, reason) {
    if (seenSkipped.has(key)) return;
    seenSkipped.add(key);
    filesSkipped++;
    filesSkippedUnsafe++;
    skippedFiles.push({ file, reason });
  }

  for (const targetPath of targetPaths) {
    const stat = lstatSync(targetPath);
    if (stat.isSymbolicLink()) {
      recordSkip(`root\0${targetPath}`, targetPath, 'path traverses symlink or escapes root');
      continue;
    }
    const gitCwd = stat.isDirectory() ? targetPath : dirname(targetPath);

    let topLevelBuf;
    try {
      topLevelBuf = runGit(['rev-parse', '--show-toplevel'], gitCwd);
    } catch {
      throw new Error(`Not inside a git repository: ${targetPath}`);
    }
    // Trim trailing CR/LF from git output without altering path bytes
    let topEnd = topLevelBuf.length;
    while (topEnd > 0 && (topLevelBuf[topEnd - 1] === 0x0A || topLevelBuf[topEnd - 1] === 0x0D)) {
      topEnd--;
    }
    const topLevelTrimmed = topLevelBuf.subarray(0, topEnd);
    const repoReal = realpathSync(topLevelTrimmed);

    if (!repoCache.has(repoReal)) {
      try {
        runGit(['rev-parse', '--verify', ref], repoReal);
      } catch {
        throw new Error(`Invalid git ref: ${ref}`);
      }

      let diffBuf;
      let wtDiffBuf;
      let untrackedBuf;
      let deletedBuf;
      try {
        diffBuf = runGit(['diff', '--name-only', '-z', '--diff-filter=ACMR', `${ref}...`], repoReal);
        wtDiffBuf = runGit(['diff', '--name-only', '-z', '--diff-filter=ACMR', 'HEAD'], repoReal);
        untrackedBuf = runGit(['ls-files', '-z', '--others', '--exclude-standard'], repoReal);
        deletedBuf = runGit(['diff', '--name-only', '-z', '--diff-filter=D', 'HEAD'], repoReal);
      } catch (err) {
        const stderr = err && err.stderr ? err.stderr.toString('utf8').trim() : '';
        throw new Error(stderr ? `Git failed: ${stderr}` : `Git failed while listing changed files for ref: ${ref}`);
      }

      const relMap = new Map();
      for (const buf of [diffBuf, wtDiffBuf, untrackedBuf]) {
        for (const item of splitBufferOnByte(buf, 0x00)) {
          const key = item.toString('latin1');
          if (!relMap.has(key)) {
            relMap.set(key, item);
          }
        }
      }
      const sortedRel = Array.from(relMap.values()).sort((a, b) => Buffer.compare(a, b));
      const deleted = new Set(splitBufferOnByte(deletedBuf, 0x00).map((item) => item.toString('latin1')));
      repoCache.set(repoReal, { sortedRel, deleted });
    }

    const lexicalInfo = findRepoLexicalRoot(resolve(targetPath), repoReal);
    if (!lexicalInfo) {
      recordSkip(`root\0${targetPath}`, targetPath, 'path traverses symlink or escapes root');
      continue;
    }

    const targetReal = realpathSync(targetPath);
    const isDir = stat.isDirectory();
    const targetRelPrefixBuf = lexicalInfo.targetParts.length > 0
      ? Buffer.from(lexicalInfo.targetParts.join('/') + '/', 'utf8')
      : null;
    const targetRelExactBuf = lexicalInfo.targetParts.length > 0
      ? Buffer.from(lexicalInfo.targetParts.join('/'), 'utf8')
      : null;

    const { sortedRel, deleted } = repoCache.get(repoReal);
    for (const relBuf of sortedRel) {
      const segBufs = splitBufferOnByte(relBuf, 0x2F);
      if (segBufs.length === 0) {
        continue;
      }
      if (segBufs.slice(0, -1).some(isSkipDirSegment)) {
        continue;
      }

      if (isDir) {
        if (targetRelPrefixBuf) {
          if (relBuf.length <= targetRelPrefixBuf.length || !relBuf.subarray(0, targetRelPrefixBuf.length).equals(targetRelPrefixBuf)) {
            continue;
          }
        }
      } else {
        if (!targetRelExactBuf || !relBuf.equals(targetRelExactBuf)) {
          continue;
        }
      }

      let relGitPath;
      try {
        relGitPath = UTF8_FATAL_DECODER.decode(relBuf);
      } catch {
        const display = formatRawPathForDisplay(relBuf);
        recordSkip(`${repoReal}\0${relBuf.toString('latin1')}`, display, 'file name is not valid UTF-8');
        continue;
      }

      const parts = relGitPath.split('/');
      if (relGitPath.startsWith('/') || parts.some((seg) => seg === '' || seg === '.' || seg === '..')) {
        recordSkip(`${repoReal}\0${relBuf.toString('latin1')}`, relGitPath, 'path traverses symlink or escapes root');
        continue;
      }

      const relFromTargetSegBufs = segBufs.slice(lexicalInfo.targetParts.length);
      const relFromTargetParts = parts.slice(lexicalInfo.targetParts.length);
      const candidateStr = isDir ? join(targetPath, ...relFromTargetParts) : targetPath;
      const candidateBuf = isDir
        ? buildBufferPath(targetPath, relFromTargetSegBufs)
        : Buffer.from(targetPath, 'utf8');

      const safe = verifyPathSafety(
        lexicalInfo.repoLexical,
        repoReal,
        candidateStr,
        candidateBuf,
        parts
      );
      const gitDeleted = deleted.has(relBuf.toString('latin1'));
      if (!safe.ok) {
        if (safe.code === 'ENOENT' && gitDeleted) {
          continue;
        }
        recordSkip(`${repoReal}\0${relBuf.toString('latin1')}`, candidateStr, safe.reason);
        continue;
      }

      if (isDir && targetReal !== repoReal && !isPathInsideRoot(targetReal, safe.fileReal, false)) {
        recordSkip(`${repoReal}\0${relBuf.toString('latin1')}`, candidateStr, 'path traverses symlink or escapes root');
        continue;
      }

      if (!seenReal.has(safe.fileReal)) {
        seenReal.add(safe.fileReal);
        selected.push({
          file: candidateStr,
          fsPath: candidateBuf,
          rootPath: lexicalInfo.repoLexical,
          rootReal: repoReal,
          relSegments: parts,
          ignoreMissing: gitDeleted,
          // Match --exclude patterns relative to the folder the user asked to scan, as a full scan does.
          ...(isDir ? { excludeBase: targetPath } : {})
        });
      }
    }
  }

  return {
    targets: selected,
    skippedFiles,
    filesSkipped,
    filesSkippedUnsafe
  };
}

const SEVERITY_TO_ANNOTATION = Object.freeze(
  Object.assign(Object.create(null), { high: 'error', medium: 'warning', low: 'notice' })
);

// GitHub's runner also treats "##[" anywhere in a line as a legacy workflow command.
function neutralizeLegacyCommands(str) {
  return String(str).replace(/##\[/g, '# #[');
}

function escapeAnnotationData(str) {
  return neutralizeLegacyCommands(str).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function escapeAnnotationProperty(str) {
  return escapeAnnotationData(str).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

function writeGithubAnnotations(findings) {
  const out = [];
  for (const f of findings) {
    const level = SEVERITY_TO_ANNOTATION[f.severity] || 'warning';
    const file = escapeAnnotationProperty(relative(process.cwd(), resolve(f.file)).split(sep).join('/') || f.file);
    const title = escapeAnnotationProperty(`GlyphGuard ${f.rule}`);
    const message = escapeAnnotationData(`${f.message}\n${f.evidence}`);
    out.push(`::${level} file=${file},line=${f.line},col=${f.column},title=${title}::${message}`);
  }
  const summary = summarizeFindings(findings);
  out.push(`GlyphGuard: ${summary.high} high, ${summary.medium} medium, ${summary.low} low.`);
  process.stdout.write(out.join('\n') + '\n');
}

const INIT_CONFIG = {
  $schema: 'https://raw.githubusercontent.com/Sanchit-hub/glyphguard/main/schema/glyphguard.schema.json',
  failOn: 'high',
  exclude: [],
  rules: {}
};

const INIT_WORKFLOW = `name: GlyphGuard

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write # lets findings appear in the Security tab (optional)

jobs:
  glyphguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Sanchit-hub/glyphguard@v1
`;

function runInit() {
  const created = [];
  const kept = [];
  const wfPath = join('.github', 'workflows', 'glyphguard.yml');
  // Check everything first so a problem never leaves a half-finished setup.
  for (const dir of ['.github', join('.github', 'workflows')]) {
    if (existsSync(dir) && !lstatSync(dir).isDirectory()) {
      throw new Error(`${dir} exists but is not a folder; nothing was created.`);
    }
  }
  if (existsSync(CONFIG_FILE_NAME) && !lstatSync(CONFIG_FILE_NAME).isFile()) {
    throw new Error(`${CONFIG_FILE_NAME} exists but is not a file; nothing was created.`);
  }
  if (existsSync(CONFIG_FILE_NAME)) {
    kept.push(CONFIG_FILE_NAME);
  } else {
    writeFileSync(CONFIG_FILE_NAME, JSON.stringify(INIT_CONFIG, null, 2) + '\n', { flag: 'wx' });
    created.push(CONFIG_FILE_NAME);
  }
  if (existsSync(wfPath)) {
    kept.push(wfPath);
  } else {
    mkdirSync(dirname(wfPath), { recursive: true });
    writeFileSync(wfPath, INIT_WORKFLOW, { flag: 'wx' });
    created.push(wfPath);
  }
  const lines = [];
  for (const f of created) lines.push(`Created ${f}`);
  for (const f of kept) lines.push(`Kept existing ${f} (not changed)`);
  lines.push(
    '',
    'Next steps:',
    '  1. Run "npx glyphguard" to scan this folder now.',
    `  2. Edit ${CONFIG_FILE_NAME} to exclude test fixtures or turn rules off.`,
    '  3. Commit both files. Pull requests will then be checked automatically.'
  );
  process.stdout.write(lines.join('\n') + '\n');
}

function useColor(opts) {
  if (opts.color !== null) return opts.color;
  if (process.env.NO_COLOR !== undefined && process.env.NO_COLOR !== '') return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return Boolean(process.stdout.isTTY);
}

const ANSI = { high: '\x1b[1;31m', medium: '\x1b[33m', low: '\x1b[36m', dim: '\x1b[2m', bold: '\x1b[1m', green: '\x1b[32m', reset: '\x1b[0m' };

function paint(color, code, text) {
  return color ? `${ANSI[code]}${text}${ANSI.reset}` : text;
}

function printRuleList(format) {
  const rules = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    severity: r.severity,
    description: r.description,
    docs: ruleHelpUri(r)
  }));
  if (format === 'json') {
    writeJsonPayload(rules);
    return;
  }
  const lines = ['ID     NAME                         DEFAULT  DESCRIPTION'];
  for (const r of rules) {
    lines.push(`${r.id}  ${r.name.padEnd(27)}  ${r.severity.padEnd(7)}  ${r.description}`);
  }
  lines.push('', `Full rule docs: ${RULES_DOC_URI}`);
  process.stdout.write(lines.join('\n') + '\n');
}

function formatHumanReport({
  findings,
  filesScanned,
  filesSkipped,
  filesSkippedForSize = 0,
  filesSkippedUnreadable = 0,
  filesSkippedUnsafe = 0,
  joinersExempted,
  invisibleExempted = 0,
  suppressed = 0,
  disabled = 0,
  filesExcluded = 0,
  summary,
  color = false
}) {
  const lines = [];
  for (const f of findings) {
    const sev = paint(color, f.severity, f.severity.toUpperCase().padEnd(6, ' '));
    const safeFile = paint(color, 'bold', sanitizeMessageText(f.file));
    lines.push(`${safeFile}:${f.line}:${f.column}  ${sev}  ${f.rule}  ${f.message}`);
    lines.push(paint(color, 'dim', `  ${f.evidence}`));
  }
  if (findings.length > 0) {
    lines.push('');
  }
  const skipDetails = [];
  if (filesSkippedForSize > 0) {
    skipDetails.push(`${filesSkippedForSize} file(s) skipped because they exceed --max-size`);
  }
  if (filesSkippedUnreadable > 0) {
    skipDetails.push(`${filesSkippedUnreadable} file(s) could not be read`);
  }
  if (filesSkippedUnsafe > 0) {
    skipDetails.push(`${filesSkippedUnsafe} file(s) skipped due to unsafe path or invalid UTF-8`);
  }
  const skipDetailText = skipDetails.length > 0 ? ` (${skipDetails.join(', ')})` : '';
  const excludedText = filesExcluded > 0 ? `, excluded ${filesExcluded} path(s)` : '';
  lines.push(
    `Scanned ${filesScanned} file(s), skipped ${filesSkipped} file(s)${skipDetailText}${excludedText}. ` +
    `Findings: ${summary.high} high, ${summary.medium} medium, ${summary.low} low.`
  );
  if (suppressed > 0) {
    lines.push(`Note: ${suppressed} finding(s) hidden by glyphguard-ignore comments (use --no-inline-ignore to show them).`);
  }
  if (disabled > 0) {
    lines.push(`Note: ${disabled} finding(s) from rules turned off in config or --disable.`);
  }
  if (joinersExempted > 0) {
    const noun = joinersExempted === 1 ? 'joiner' : 'joiners';
    const verb = joinersExempted === 1 ? 'was' : 'were';
    lines.push(
      `Note: ${joinersExempted} zero-width ${noun} in Arabic/Indic text ${verb} allowed as normal script use and not fully checked.`
    );
  }
  if (invisibleExempted > 0) {
    const noun = invisibleExempted === 1 ? 'space' : 'spaces';
    const verb = invisibleExempted === 1 ? 'was' : 'were';
    lines.push(
      `Note: ${invisibleExempted} zero-width ${noun} in Thai/Khmer/Southeast-Asian script text ${verb} allowed as normal word-break use and not fully checked.`
    );
  }
  lines.push(findings.length === 0 ? paint(color, 'green', CLEAN_DISCLAIMER) : FINDINGS_DISCLAIMER);
  return lines.join('\n') + '\n';
}

async function loadBeforeRenameHook() {
  const hookPath = process.env.GLYPHGUARD_TEST_BEFORE_RENAME;
  if (!hookPath) return undefined;
  const mod = await import(pathToFileURL(resolve(hookPath)).href);
  const fn = mod.default ?? mod.beforeRename;
  if (typeof fn !== 'function') {
    throw new Error(`GLYPHGUARD_TEST_BEFORE_RENAME module must export a function: ${hookPath}`);
  }
  return fn;
}

function runStdin(opts, policyOptions, color) {
  let buf;
  try {
    buf = readFileSync(0);
  } catch (err) {
    process.stderr.write(`Error reading standard input: ${sanitizeMessageText(err.message)}\n`);
    process.exitCode = 2;
    return;
  }
  const file = opts.stdinFilename ?? '<stdin>';
  let findings = [];
  let detail = { suppressed: 0, disabled: 0, joinersExempted: 0, invisibleExempted: 0 };
  let skipped = 0;
  let skippedForSize = 0;
  if (buf.length > opts.maxSize) {
    skipped = 1;
    skippedForSize = 1;
  } else if (buf.subarray(0, 8000).includes(0)) {
    skipped = 1;
  } else {
    detail = scanTextDetailed(buf.toString('utf8'), {
      file,
      rules: policyOptions.rules,
      inlineIgnore: policyOptions.inlineIgnore
    });
    findings = detail.findings;
  }
  if (skipped) {
    const reason = skippedForSize ? 'exceeds --max-size' : 'binary input (contains NUL bytes)';
    const line = neutralizeLegacyCommands(`Skipped ${sanitizeMessageText(file)}: ${reason}`) + '\n';
    if (opts.format === 'text') process.stdout.write(line + '\n');
    else process.stderr.write(line);
  }
  const summary = summarizeFindings(findings);
  if (opts.format === 'json') {
    writeJsonPayload({
      version: pkg.version,
      filesScanned: 1 - skipped,
      filesSkipped: skipped,
      filesSkippedForSize: skippedForSize,
      filesSkippedUnreadable: 0,
      filesExcluded: 0,
      suppressed: detail.suppressed,
      disabled: detail.disabled,
      joinersExempted: detail.joinersExempted,
      invisibleExempted: detail.invisibleExempted,
      findings,
      summary
    });
  } else if (opts.format === 'sarif') {
    writeJsonPayload(buildSarifReport(findings, []));
  } else if (opts.format === 'github') {
    writeGithubAnnotations(findings);
  } else {
    process.stdout.write(formatHumanReport({
      findings,
      filesScanned: 1 - skipped,
      filesSkipped: skipped,
      filesSkippedForSize: skippedForSize,
      joinersExempted: detail.joinersExempted,
      invisibleExempted: detail.invisibleExempted,
      suppressed: detail.suppressed,
      disabled: detail.disabled,
      summary,
      color
    }));
  }
  const failed = exceedsFailOn(findings, opts.failOn) || (opts.failOnSkip && skippedForSize > 0);
  process.exitCode = failed ? 1 : 0;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${sanitizeMessageText(err.message)}\n`);
    process.exitCode = 2;
    return;
  }

  if (opts.help) {
    printHelp();
    process.exitCode = 0;
    return;
  }

  if (opts.version) {
    process.stdout.write(`${pkg.version}\n`);
    process.exitCode = 0;
    return;
  }

  if (opts.init) {
    try {
      runInit();
      process.exitCode = 0;
    } catch (err) {
      process.stderr.write(`Error: ${sanitizeMessageText(err.message)}\n`);
      process.exitCode = 2;
    }
    return;
  }

  if (opts.listRules) {
    printRuleList(opts.format);
    process.exitCode = 0;
    return;
  }

  // Settings: built-in defaults < config file < command-line flags.
  let config = {};
  if (!opts.noConfig) {
    const configPath = opts.config ?? (existsSync(CONFIG_FILE_NAME) ? CONFIG_FILE_NAME : null);
    if (configPath) {
      try {
        config = loadConfigFile(configPath);
      } catch (err) {
        process.stderr.write(`Error: ${sanitizeMessageText(err.message)}\n`);
        process.exitCode = 2;
        return;
      }
    }
  } else if (opts.config) {
    process.stderr.write('Error: --config and --no-config cannot be used together.\n');
    process.exitCode = 2;
    return;
  }
  opts.failOn = opts.failOn ?? config.failOn ?? 'high';
  opts.maxSize = opts.maxSize ?? config.maxSize ?? DEFAULT_MAX_SIZE;
  opts.inlineIgnore = opts.inlineIgnore ?? config.inlineIgnore ?? true;
  const exclude = [...(config.exclude ?? []), ...opts.exclude];
  const rules = Object.assign(Object.create(null), config.rules ?? {});
  for (const id of opts.disable) rules[id] = 'off';
  const policyOptions = {
    exclude,
    rules: Object.keys(rules).length > 0 ? normalizeRuleSettings(rules) : null,
    inlineIgnore: opts.inlineIgnore
  };
  const color = opts.format === 'text' && useColor(opts);

  if (opts.paths.includes('-')) {
    if (opts.paths.length !== 1 || opts.fix || opts.changed !== null) {
      process.stderr.write('Error: "-" (standard input) cannot be combined with other paths, --fix or --changed.\n');
      process.exitCode = 2;
      return;
    }
    runStdin(opts, policyOptions, color);
    return;
  }

  if (opts.fix && opts.format !== 'text') {
    process.stderr.write(`Error: --fix cannot be used with --format ${opts.format}.\n`);
    process.exitCode = 2;
    return;
  }

  if (opts.paths.length === 0) {
    // No path given: scan the current folder.
    opts.paths = ['.'];
  }

  let scanTargets = opts.paths;
  let changedSkippedFiles = [];
  let changedFilesSkipped = 0;
  let changedFilesSkippedUnsafe = 0;

  if (opts.changed !== null) {
    try {
      const changedRes = resolveChangedPaths(opts.paths, opts.changed);
      scanTargets = changedRes.targets;
      changedSkippedFiles = changedRes.skippedFiles;
      changedFilesSkipped = changedRes.filesSkipped;
      changedFilesSkippedUnsafe = changedRes.filesSkippedUnsafe;
    } catch (err) {
      process.stderr.write(`Error: ${sanitizeMessageText(err.message)}\n`);
      process.exitCode = 2;
      return;
    }
  }

  let fixResult = null;
  if (opts.fix) {
    let beforeRename;
    try {
      beforeRename = await loadBeforeRenameHook();
      fixResult = fixPaths(scanTargets, {
        exclude,
        maxSize: opts.maxSize,
        failOnSkip: opts.failOnSkip,
        beforeRename,
        onWarning: (message) => process.stderr.write(`Warning: ${sanitizeMessageText(message)}\n`)
      });
    } catch (err) {
      process.stderr.write(`Error fixing path: ${sanitizeMessageText(err.message)}\n`);
      process.exitCode = 2;
      return;
    }
    for (const item of fixResult.fixedFiles) {
      const details = Object.entries(item.byRule)
        .map(([rule, count]) => `${rule}: ${count}`)
        .join(', ');
      process.stdout.write(
        `Fixed ${sanitizeMessageText(item.file)}: removed ${item.removedCount} character(s) (${details})\n`
      );
    }
  }

  let result;
  try {
    result = scanPaths(scanTargets, { ...policyOptions, maxSize: opts.maxSize, failOnSkip: opts.failOnSkip });
  } catch (err) {
    process.stderr.write(`Error scanning path: ${sanitizeMessageText(err.message)}\n`);
    process.exitCode = 2;
    return;
  }

  const allSkippedFiles = [];
  const seenSkipKey = new Set();
  for (const s of [
    ...changedSkippedFiles,
    ...(fixResult ? fixResult.skippedFiles : []),
    ...result.skippedFiles
  ]) {
    const key = `${s.file}\0${s.reason}`;
    if (!seenSkipKey.has(key)) {
      seenSkipKey.add(key);
      allSkippedFiles.push(s);
    }
  }

  const resultSkipKeys = new Set(result.skippedFiles.map((s) => `${s.file}\0${s.reason}`));
  const fixOnlySkippedCount = fixResult
    ? fixResult.skippedFiles.filter((s) => !resultSkipKeys.has(`${s.file}\0${s.reason}`)).length
    : 0;

  const totalFilesSkipped = result.filesSkipped + changedFilesSkipped + fixOnlySkippedCount;
  const totalFilesSkippedUnsafe = result.filesSkippedUnsafe + changedFilesSkippedUnsafe + fixOnlySkippedCount;

  if (opts.format === 'text') {
    for (const s of allSkippedFiles) {
      process.stdout.write(`Skipped ${sanitizeMessageText(s.file)}: ${s.reason}\n`);
    }
    if ((fixResult && fixResult.fixedFiles.length > 0) || allSkippedFiles.length > 0) {
      process.stdout.write('\n');
    }
  } else if (opts.format === 'sarif' || opts.format === 'github') {
    for (const s of allSkippedFiles) {
      process.stderr.write(neutralizeLegacyCommands(`Skipped ${sanitizeMessageText(s.file)}: ${s.reason}`) + '\n');
    }
  }

  const summary = summarizeFindings(result.findings);

  if (opts.format === 'json') {
    const payload = {
      version: pkg.version,
      filesScanned: result.filesScanned,
      filesSkipped: totalFilesSkipped,
      filesSkippedForSize: result.filesSkippedForSize,
      filesSkippedUnreadable: result.filesSkippedUnreadable,
      ...(totalFilesSkippedUnsafe > 0 ? { filesSkippedUnsafe: totalFilesSkippedUnsafe } : {}),
      ...(allSkippedFiles.length > 0 ? { skippedFiles: allSkippedFiles } : {}),
      filesExcluded: result.filesExcluded,
      suppressed: result.suppressed,
      disabled: result.disabled,
      joinersExempted: result.joinersExempted,
      invisibleExempted: result.invisibleExempted,
      findings: result.findings,
      summary
    };
    writeJsonPayload(payload);
  } else if (opts.format === 'sarif') {
    writeJsonPayload(buildSarifReport(result.findings, opts.paths));
  } else if (opts.format === 'github') {
    writeGithubAnnotations(result.findings);
  } else {
    process.stdout.write(
      formatHumanReport({
        findings: result.findings,
        filesScanned: result.filesScanned,
        filesSkipped: totalFilesSkipped,
        filesSkippedForSize: result.filesSkippedForSize,
        filesSkippedUnreadable: result.filesSkippedUnreadable,
        filesSkippedUnsafe: totalFilesSkippedUnsafe,
        joinersExempted: result.joinersExempted,
        invisibleExempted: result.invisibleExempted,
        suppressed: result.suppressed,
        disabled: result.disabled,
        filesExcluded: result.filesExcluded,
        summary,
        color
      })
    );
  }

  const failedOnFindings = exceedsFailOn(result.findings, opts.failOn);
  const failedOnSkip = opts.failOnSkip && (
    result.filesSkippedForSize > 0 ||
    result.filesSkippedUnreadable > 0 ||
    totalFilesSkippedUnsafe > 0
  );
  process.exitCode = (failedOnFindings || failedOnSkip) ? 1 : 0;
}

await main();

// Project policy: config file, path excludes, rule overrides and inline ignore comments.
import { readFileSync } from 'node:fs';
import { RULES } from './rules.js';

export const CONFIG_FILE_NAME = '.glyphguard.json';

const RULE_SETTINGS = new Set(['off', 'low', 'medium', 'high']);
const FAIL_ON_LEVELS = new Set(['none', 'low', 'medium', 'high']);
const CONFIG_KEYS = new Set(['$schema', 'failOn', 'maxSize', 'exclude', 'rules', 'inlineIgnore']);

/**
 * Validate a config object (already parsed from JSON). Returns a normalized copy.
 * Throws an Error with a readable message on the first problem.
 */
export function normalizeConfig(raw, source = 'config') {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`${source}: expected a JSON object.`);
  }
  for (const key of Object.keys(raw)) {
    if (!CONFIG_KEYS.has(key)) {
      throw new Error(`${source}: unknown key "${key}". Allowed keys: failOn, maxSize, exclude, rules, inlineIgnore.`);
    }
  }
  const out = {};
  if (raw.failOn !== undefined) {
    if (!FAIL_ON_LEVELS.has(raw.failOn)) {
      throw new Error(`${source}: "failOn" must be one of high, medium, low, none.`);
    }
    out.failOn = raw.failOn;
  }
  if (raw.maxSize !== undefined) {
    if (!Number.isSafeInteger(raw.maxSize) || raw.maxSize < 0) {
      throw new Error(`${source}: "maxSize" must be a non-negative integer (bytes).`);
    }
    out.maxSize = raw.maxSize;
  }
  if (raw.exclude !== undefined) {
    if (!Array.isArray(raw.exclude) || raw.exclude.some((p) => typeof p !== 'string' || p.trim() === '')) {
      throw new Error(`${source}: "exclude" must be an array of non-empty glob strings.`);
    }
    out.exclude = raw.exclude.slice();
  }
  if (raw.rules !== undefined) {
    out.rules = normalizeRuleSettings(raw.rules, source);
  }
  if (raw.inlineIgnore !== undefined) {
    if (typeof raw.inlineIgnore !== 'boolean') {
      throw new Error(`${source}: "inlineIgnore" must be true or false.`);
    }
    out.inlineIgnore = raw.inlineIgnore;
  }
  return out;
}

export function normalizeRuleSettings(rules, source = 'rules') {
  if (rules === null || typeof rules !== 'object' || Array.isArray(rules)) {
    throw new Error(`${source}: "rules" must be an object such as { "GG011": "off" }.`);
  }
  const out = Object.create(null);
  for (const [id, setting] of Object.entries(rules)) {
    if (!Object.hasOwn(RULES, id)) {
      throw new Error(`${source}: unknown rule "${id}". Run "glyphguard --list-rules" to see rule IDs.`);
    }
    if (!RULE_SETTINGS.has(setting)) {
      throw new Error(`${source}: rule ${id} must be "off", "low", "medium" or "high".`);
    }
    out[id] = setting;
  }
  return out;
}

export function loadConfigFile(filePath) {
  let text;
  try {
    text = readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`Cannot read config file ${filePath}: ${err.code || err.message}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
  } catch (err) {
    throw new Error(`Config file ${filePath} is not valid JSON: ${err.message}`);
  }
  return normalizeConfig(parsed, filePath);
}

/** Parse a comma-separated list of rule IDs (for --disable). */
export function parseRuleList(value, flag = '--disable') {
  const ids = String(value).split(',').map((s) => s.trim().toUpperCase()).filter(Boolean);
  if (ids.length === 0) throw new Error(`${flag} needs one or more rule IDs, e.g. ${flag} GG011,GG012.`);
  for (const id of ids) {
    if (!Object.hasOwn(RULES, id)) {
      throw new Error(`Unknown rule "${id}" in ${flag}. Run "glyphguard --list-rules" to see rule IDs.`);
    }
  }
  return ids;
}

// ---------- globs ----------

function escapeRegex(ch) {
  return /[\\^$.*+?()[\]{}|]/.test(ch) ? `\\${ch}` : ch;
}

/**
 * Compile a gitignore-style glob to a matcher over forward-slash relative paths.
 * - `*` matches within one path segment, `?` one character, `**` any number of segments.
 * - A pattern without `/` (other than a trailing one) matches the name at any depth.
 * - A leading `/` anchors the pattern to the scan root; a trailing `/` is ignored.
 * A path also matches when any of its parent folders matches.
 */
export function compileGlob(pattern) {
  let p = String(pattern).trim().replace(/\\/g, '/');
  while (p.startsWith('./')) p = p.slice(2);
  const anchored = p.startsWith('/');
  if (anchored) p = p.replace(/^\/+/, '');
  p = p.replace(/\/+$/, '');
  const hasSlash = p.includes('/');
  let re = '';
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === '*') {
      if (p[i + 1] === '*') {
        const atSegStart = i === 0 || p[i - 1] === '/';
        const atSegEnd = i + 2 === p.length || p[i + 2] === '/';
        if (atSegStart && atSegEnd) {
          if (i + 2 === p.length) {
            re += '.*';
            i += 1;
          } else {
            re += '(?:.*/)?';
            i += 2;
          }
          continue;
        }
        re += '[^/]*';
        i += 1;
        continue;
      }
      re += '[^/]*';
    } else if (ch === '?') {
      re += '[^/]';
    } else {
      re += escapeRegex(ch);
    }
  }
  const prefix = hasSlash || anchored ? '^' : '^(?:.*/)?';
  const regex = new RegExp(`${prefix}${re}(?:/.*)?$`, 'u');
  return (relPath) => regex.test(relPath);
}

export function createExcludeMatcher(patterns) {
  if (!patterns || patterns.length === 0) return null;
  const matchers = patterns.map(compileGlob);
  return (relPath) => {
    const norm = String(relPath).replace(/^(\.\/)+/, '');
    return norm !== '' && matchers.some((m) => m(norm));
  };
}

// ---------- inline ignore comments ----------

// A directive only counts inside a comment: it must directly follow a comment marker
// (<!--, //, /*, #, --, ;, %, REM or ') so ordinary prose that mentions it has no effect.
const DIRECTIVE_RE = /(?:<!--|\/\/|\/\*|#|--|;|%|\bREM\b|')[ \t]*glyphguard-ignore(-next-line|-line|-file)\b[ \t]*((?:GG\d{3}[ \t]*,?[ \t]*)*)/g;
const LINE_SPLIT_RE = /\r\n|[\r\n\u2028\u2029]/;

/**
 * Find inline ignore directives in a file. Each directive must be in a comment and name rule IDs:
 *   glyphguard-ignore-line GG011
 *   glyphguard-ignore-next-line GG007, GG011
 *   glyphguard-ignore-file GG011
 * Returns null when the text has none.
 */
export function parseInlineDirectives(text) {
  if (typeof text !== 'string' || !text.includes('glyphguard-ignore')) return null;
  const byLine = new Map();
  const fileRules = new Set();
  const lines = text.split(LINE_SPLIT_RE);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.includes('glyphguard-ignore')) continue;
    DIRECTIVE_RE.lastIndex = 0;
    let m;
    while ((m = DIRECTIVE_RE.exec(line)) !== null) {
      const ids = (m[2].match(/GG\d{3}/g) || []).filter((id) => Object.hasOwn(RULES, id));
      if (ids.length === 0) continue;
      if (m[1] === '-file') {
        for (const id of ids) fileRules.add(id);
        continue;
      }
      const target = m[1] === '-line' ? i + 1 : i + 2;
      if (!byLine.has(target)) byLine.set(target, new Set());
      for (const id of ids) byLine.get(target).add(id);
    }
  }
  if (byLine.size === 0 && fileRules.size === 0) return null;
  return { byLine, fileRules };
}

/**
 * Apply rule overrides and inline directives to one file's findings.
 * High-severity findings are never hidden by inline comments: the scanned file
 * could be the attacker's. Use the config file to turn those off.
 */
export function applyPolicy(findings, text, { rules = null, inlineIgnore = true } = {}) {
  let suppressed = 0;
  let disabled = 0;
  const directives = inlineIgnore ? parseInlineDirectives(text) : null;
  const kept = [];
  for (const f of findings) {
    const setting = rules ? rules[f.rule] : undefined;
    if (setting === 'off') {
      disabled++;
      continue;
    }
    if (setting) {
      f.severity = setting;
    }
    if (directives && f.severity !== 'high') {
      const lineSet = directives.byLine.get(f.line);
      if (directives.fileRules.has(f.rule) || (lineSet && lineSet.has(f.rule))) {
        suppressed++;
        continue;
      }
    }
    kept.push(f);
  }
  return { findings: kept, suppressed, disabled };
}

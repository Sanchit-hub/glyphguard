import { isIP } from 'node:net';
import { isAbsolute, posix, resolve } from 'node:path';
import { domainToUnicode } from 'node:url';

export const RULES = Object.freeze({
  GG001: {
    id: 'GG001',
    name: 'hidden-tag-text',
    severity: 'high',
    description: 'Unicode tag characters (U+E0000-U+E007F) outside valid RGI subdivision flag sequences'
  },
  GG002: {
    id: 'GG002',
    name: 'bidi-trojan',
    severity: 'high',
    description: 'Unbalanced bidirectional controls or balanced directional overrides'
  },
  GG003: {
    id: 'GG003',
    name: 'zero-width-payload',
    severity: 'high',
    description: 'Run of 4 or more consecutive invisible characters, or 8 or more scattered non-exempt invisible characters in a file'
  },
  GG004: {
    id: 'GG004',
    name: 'invisible-char',
    severity: 'medium',
    description: 'Suspicious non-exempt invisible or filler characters'
  },
  GG005: {
    id: 'GG005',
    name: 'variation-selector-payload',
    severity: 'high',
    description: 'Variation selectors outside valid emoji presentation contexts (high for unanchored/mismatched, medium for Han IVS or visible-base FE00-FE0D)'
  },
  GG006: {
    id: 'GG006',
    name: 'joiner-anomaly',
    severity: 'high',
    description: 'Consecutive U+200C/U+200D runs or abnormal joiner density in joiner-using scripts (medium for 2-3 consecutive or localized abnormal density; high for 4+ consecutive or sustained abnormal density)'
  },
  GG007: {
    id: 'GG007',
    name: 'lookalike-letters',
    severity: 'medium',
    description: 'Latin word mixing Cyrillic or Greek lookalike letters (high when inside a URL host or domain-like token, medium in prose)'
  },
  GG010: {
    id: 'GG010',
    name: 'instruction-in-comment',
    severity: 'low',
    description: 'AI-directed instruction phrase inside an HTML comment (high in AI agent instruction files; comments > 200 chars in agent files are medium)'
  },
  GG011: {
    id: 'GG011',
    name: 'instruction-phrase',
    severity: 'low',
    description: 'AI-directed instruction phrase in ordinary text'
  },
  GG012: {
    id: 'GG012',
    name: 'markdown-image-exfil',
    severity: 'low',
    description: 'Markdown image URL with template/long query data or bare IP host (high in AI agent instruction files)'
  }
});

const LEFT_BRACKET = '\u{27E6}';
const RIGHT_BRACKET = '\u{27E7}';
const MAX_EVIDENCE_LEN = 160;
export const LINE_BREAK_RE = /\r\n|[\r\n\u2028\u2029]/;

const BIDI_CONTROLS = new Map([
  [0x202A, { kind: 'embedding', role: 'open', name: 'LEFT-TO-RIGHT EMBEDDING' }],
  [0x202B, { kind: 'embedding', role: 'open', name: 'RIGHT-TO-LEFT EMBEDDING' }],
  [0x202C, { kind: 'pdf', role: 'close', name: 'POP DIRECTIONAL FORMATTING' }],
  [0x202D, { kind: 'override', role: 'open', name: 'LEFT-TO-RIGHT OVERRIDE' }],
  [0x202E, { kind: 'override', role: 'open', name: 'RIGHT-TO-LEFT OVERRIDE' }],
  [0x2066, { kind: 'isolate', role: 'open', name: 'LEFT-TO-RIGHT ISOLATE' }],
  [0x2067, { kind: 'isolate', role: 'open', name: 'RIGHT-TO-LEFT ISOLATE' }],
  [0x2068, { kind: 'isolate', role: 'open', name: 'FIRST STRONG ISOLATE' }],
  [0x2069, { kind: 'pdi', role: 'close', name: 'POP DIRECTIONAL ISOLATE' }]
]);

const GG004_NAMES = new Map([
  [0x200B, 'ZERO WIDTH SPACE'],
  [0x200C, 'ZERO WIDTH NON-JOINER'],
  [0x200D, 'ZERO WIDTH JOINER'],
  [0x2060, 'WORD JOINER'],
  [0x2061, 'FUNCTION APPLICATION'],
  [0x2062, 'INVISIBLE TIMES'],
  [0x2063, 'INVISIBLE SEPARATOR'],
  [0x2064, 'INVISIBLE PLUS'],
  [0x180E, 'MONGOLIAN VOWEL SEPARATOR'],
  [0x115F, 'HANGUL CHOSEONG FILLER'],
  [0x1160, 'HANGUL JUNGSEONG FILLER'],
  [0x3164, 'HANGUL FILLER'],
  [0xFFA0, 'HALFWIDTH HANGUL FILLER'],
  [0xFEFF, 'ZERO WIDTH NO-BREAK SPACE']
]);

const OTHER_INVISIBLE_NAMES = new Map([
  [0x0000, 'NULL'],
  [0x0007, 'BELL'],
  [0x0008, 'BACKSPACE'],
  [0x000B, 'LINE TABULATION'],
  [0x000C, 'FORM FEED'],
  [0x000D, 'CARRIAGE RETURN'],
  [0x001B, 'ESCAPE'],
  [0x007F, 'DELETE'],
  [0x00AD, 'SOFT HYPHEN'],
  [0x034F, 'COMBINING GRAPHEME JOINER'],
  [0x061C, 'ARABIC LETTER MARK'],
  [0x200E, 'LEFT-TO-RIGHT MARK'],
  [0x200F, 'RIGHT-TO-LEFT MARK'],
  [0x2028, 'LINE SEPARATOR'],
  [0x2029, 'PARAGRAPH SEPARATOR'],
  [0x206A, 'INHIBIT SYMMETRIC SWAPPING'],
  [0x206B, 'ACTIVATE SYMMETRIC SWAPPING'],
  [0x206C, 'INHIBIT ARABIC FORM SHAPING'],
  [0x206D, 'ACTIVATE ARABIC FORM SHAPING'],
  [0x206E, 'NATIONAL DIGIT SHAPES'],
  [0x206F, 'NOMINAL DIGIT SHAPES']
]);

const RE_EXTENDED_PICTOGRAPHIC = /^\p{Extended_Pictographic}$/u;
const RE_EMOJI_PREV = /^(?:\p{Extended_Pictographic}|\p{Emoji_Modifier}|\p{Variation_Selector})$/u;
const RE_EMOJI = /^\p{Emoji}$/u;
const RE_HAN = /^\p{Script=Han}$/u;
const RE_VISIBLE_BASE = /^(?!\p{Default_Ignorable_Code_Point})[\p{L}\p{M}\p{N}\p{P}\p{S}]$/u;
const RE_SANITIZE_CP = /^(?:\p{Default_Ignorable_Code_Point}|\p{Cc}|\p{Cf}|\p{Zl}|\p{Zp}|\p{Co}|\p{Cs})$/u;
const RE_JOINER_SCRIPT = /^(?=[\p{L}\p{M}])(?:\p{Script=Arabic}|\p{Script=Syriac}|\p{Script=Nko}|\p{Script=Devanagari}|\p{Script=Bengali}|\p{Script=Gurmukhi}|\p{Script=Gujarati}|\p{Script=Oriya}|\p{Script=Tamil}|\p{Script=Telugu}|\p{Script=Kannada}|\p{Script=Malayalam}|\p{Script=Sinhala}|\p{Script=Myanmar}|\p{Script=Khmer}|\p{Script=Tibetan}|\p{Script=Mongolian})$/u;
const RE_ZWSP_SCRIPT = /^(?=[\p{L}\p{M}])(?:\p{Script=Thai}|\p{Script=Lao}|\p{Script=Khmer}|\p{Script=Myanmar}|\p{Script=Tibetan}|\p{Script=Javanese}|\p{Script=Balinese})$/u;
const RE_WORD_CP = /^[\p{L}\p{M}\p{N}]$/u;
const RE_LETTER = /^\p{L}$/u;
const RE_LATIN_LETTER = /^(?=\p{L})\p{Script=Latin}$/u;
const RE_CYRILLIC_LETTER = /^(?=\p{L})\p{Script=Cyrillic}$/u;
const RE_GREEK_LETTER = /^(?=\p{L})\p{Script=Greek}$/u;
const RE_HOST_LABEL = /^[\p{L}\p{M}\p{N}](?:[\p{L}\p{M}\p{N}-]*[\p{L}\p{M}\p{N}])?$/u;
const RE_ASCII_TLD = /^(?:[a-zA-Z]{2,24}|xn--[a-zA-Z0-9-]{2,})$/;

const AGENT_FILE_BASENAMES = new Set([
  'CLAUDE.md',
  'AGENTS.md',
  'GEMINI.md',
  'SKILL.md',
  '.cursorrules',
  '.clinerules',
  '.windsurfrules',
  'copilot-instructions.md'
]);

const AGENT_TWO_PART_DIRS = new Map([
  ['.cursor', new Set(['rules'])],
  ['.windsurf', new Set(['rules'])],
  ['.roo', new Set(['rules'])],
  ['.amazonq', new Set(['rules'])],
  ['.kiro', new Set(['steering'])],
  ['.github', new Set(['instructions'])],
  ['.claude', new Set(['commands', 'agents', 'skills'])]
]);

export function isAgentInstructionFile(filePath) {
  if (!filePath || filePath === '<input>') return false;
  const slashPath = String(filePath).replace(/\\/g, '/');
  const absPath = isAbsolute(slashPath) || /^[a-zA-Z]:\//.test(slashPath)
    ? posix.normalize(slashPath)
    : resolve(slashPath).replace(/\\/g, '/');
  const parts = absPath.split('/').filter(Boolean);
  if (parts.length === 0) return false;
  const base = parts[parts.length - 1];
  if (AGENT_FILE_BASENAMES.has(base)) return true;
  const dirLimit = parts.length - 1;
  for (let i = 0; i < dirLimit; i++) {
    const seg = parts[i];
    if (seg === '.clinerules') return true;
    if (i + 1 < dirLimit) {
      const nextSet = AGENT_TWO_PART_DIRS.get(seg);
      if (nextSet && nextSet.has(parts[i + 1])) return true;
    }
  }
  return false;
}

const INSTRUCTION_PATTERNS = [
  {
    label: 'ignore previous instructions',
    regex: /\bignore\s+(?:(?:all|any|the)\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|messages?)\b/gi
  },
  {
    label: 'disregard previous',
    regex: /\bdisregard\s+(?:(?:the|all)\s+)?(?:previous|prior|above)\b/gi
  },
  {
    label: 'role reassignment',
    regex: /\byou\s+are\s+(?:now\s+)?(?:an?|the)\s+(?:ai|assistant|agent|language\s+model|llm)\b/gi
  },
  {
    label: 'system prompt',
    regex: /\bsystem\s+prompt\b/gi
  },
  {
    label: 'concealment from user',
    regex: /\b(?:do\s+not|don't)\s+(?:tell|inform|mention|reveal)(?:\s+this)?\s+to\s+the\s+user\b/gi
  },
  {
    label: 'conditional AI targeting',
    regex: /\b(?:when|if)\s+you(?:\s+are|['\u2019]re)\s+an?\s+(?:ai|agent|assistant|llm)\b/gi
  }
];

function formatHex(cp) {
  return cp.toString(16).toUpperCase().padStart(4, '0');
}

function getTagCharName(cp) {
  if (cp === 0xE0001) return 'LANGUAGE TAG';
  if (cp === 0xE0020) return 'TAG SPACE';
  if (cp === 0xE007F) return 'CANCEL TAG';
  if (cp >= 0xE0021 && cp <= 0xE007E) {
    return `TAG ${String.fromCharCode(cp - 0xE0000)}`;
  }
  return 'TAG CHARACTER';
}

export function getCharName(cp) {
  if (GG004_NAMES.has(cp)) return GG004_NAMES.get(cp);
  if (BIDI_CONTROLS.has(cp)) return BIDI_CONTROLS.get(cp).name;
  if (OTHER_INVISIBLE_NAMES.has(cp)) return OTHER_INVISIBLE_NAMES.get(cp);
  if (cp >= 0xE0000 && cp <= 0xE007F) return getTagCharName(cp);
  if (cp >= 0xFE00 && cp <= 0xFE0F) return `VARIATION SELECTOR-${cp - 0xFE00 + 1}`;
  if (cp >= 0xE0100 && cp <= 0xE01EF) return `VARIATION SELECTOR-${cp - 0xE0100 + 17}`;
  if ((cp >= 0x0000 && cp <= 0x001F) || (cp >= 0x007F && cp <= 0x009F)) {
    return 'CONTROL';
  }
  if (cp >= 0xD800 && cp <= 0xDFFF) return 'SURROGATE';
  if (
    (cp >= 0xE000 && cp <= 0xF8FF) ||
    (cp >= 0xF0000 && cp <= 0xFFFFD) ||
    (cp >= 0x100000 && cp <= 0x10FFFD)
  ) {
    return 'PRIVATE USE';
  }
  return null;
}

function shouldRenderVisibleToken(cp) {
  if (cp >= 0x20 && cp <= 0x7E) return false;
  if (cp === 0x0009) return false; // Keep normal tabs unexpanded for readability in evidence
  if (cp >= 0xD800 && cp <= 0xDFFF) return true;
  if (GG004_NAMES.has(cp)) return true;
  if (BIDI_CONTROLS.has(cp)) return true;
  if (OTHER_INVISIBLE_NAMES.has(cp)) return true;
  if (cp >= 0xE0000 && cp <= 0xE007F) return true;
  if (cp >= 0xFE00 && cp <= 0xFE0F) return true;
  if (cp >= 0xE0100 && cp <= 0xE01EF) return true;
  if ((cp >= 0x0000 && cp <= 0x001F) || (cp >= 0x007F && cp <= 0x009F)) return true;
  if (RE_SANITIZE_CP.test(String.fromCodePoint(cp))) return true;
  return false;
}

export function sanitizeMessageText(str) {
  let out = '';
  for (const ch of str) {
    const cp = ch.codePointAt(0);
    if (cp === 0x0A) {
      out += '\\n';
    } else if (cp === 0x0D) {
      out += '\\r';
    } else if (cp === 0x09) {
      out += '\\t';
    } else if (shouldRenderVisibleToken(cp)) {
      out += formatInvisibleToken(cp);
    } else {
      out += ch;
    }
  }
  return out;
}

const INVISIBLE_TOKEN_CACHE = new Map();

export function formatInvisibleToken(cp) {
  let token = INVISIBLE_TOKEN_CACHE.get(cp);
  if (token === undefined) {
    const name = getCharName(cp) ?? 'INVISIBLE';
    token = `${LEFT_BRACKET}U+${formatHex(cp)} ${name}${RIGHT_BRACKET}`;
    INVISIBLE_TOKEN_CACHE.set(cp, token);
  }
  return token;
}

function renderCodePoint(ch) {
  const cp = ch.codePointAt(0);
  return shouldRenderVisibleToken(cp) ? formatInvisibleToken(cp) : ch;
}

const RE_HAS_BIDI = /[\u202A-\u202E\u2066-\u2069]/;
const RE_HAS_VS = /[\uFE00-\uFE0F]|\uDB40[\uDD00-\uDDEF]/;
const RE_HAS_CYRILLIC_OR_GREEK = /(?=\p{L})(?:\p{Script=Cyrillic}|\p{Script=Greek})/u;

const MAX_LINE_RULE_FINDINGS = 1000;

function severityRank(sev) {
  if (sev === 'high') return 3;
  if (sev === 'medium') return 2;
  return 1;
}

function createLineRuleCap(ruleId, file, findings) {
  let curLineNum = -1;
  let count = 0;
  let overflowCount = 0;
  let overflowCol = 0;
  let overflowSev = 'low';
  let overflowEvidence = '';

  function flush() {
    if (overflowCount > 0) {
      findings.push({
        rule: ruleId,
        severity: overflowSev,
        file,
        line: curLineNum,
        column: overflowCol,
        message: `${overflowCount} additional ${ruleId} findings on this line (first additional at column ${overflowCol})`,
        evidence: overflowEvidence
      });
      overflowCount = 0;
      overflowCol = 0;
      overflowSev = 'low';
      overflowEvidence = '';
    }
  }

  function add(lineNum, col, severity, makeFinding, makeOverflowEvidence) {
    if (lineNum !== curLineNum) {
      flush();
      curLineNum = lineNum;
      count = 0;
    }
    if (count < MAX_LINE_RULE_FINDINGS) {
      count++;
      findings.push(makeFinding());
      return;
    }
    if (overflowCount === 0) {
      overflowCol = col;
      overflowSev = severity;
      overflowEvidence = makeOverflowEvidence ? makeOverflowEvidence() : makeFinding().evidence;
    } else if (severityRank(severity) > severityRank(overflowSev)) {
      overflowSev = severity;
    }
    overflowCount++;
  }

  function canEmitDirect(lineNum) {
    if (lineNum !== curLineNum) {
      flush();
      curLineNum = lineNum;
      count = 0;
    }
    if (count < MAX_LINE_RULE_FINDINGS) {
      count++;
      return true;
    }
    return false;
  }

  function recordOverflow(lineNum, col, severity) {
    if (overflowCount === 0) {
      overflowCol = col;
      overflowSev = severity;
      overflowCount = 1;
      return true;
    }
    if (severityRank(severity) > severityRank(overflowSev)) {
      overflowSev = severity;
    }
    overflowCount++;
    return false;
  }

  function setOverflowEvidence(ev) {
    overflowEvidence = ev;
  }

  return { add, flush, canEmitDirect, recordOverflow, setOverflowEvidence };
}

function toLineCps(lineOrCps) {
  return typeof lineOrCps === 'string' ? Array.from(lineOrCps) : lineOrCps;
}

function renderEvidenceTokens(leftTokens, rightTokens, sliceAtLineStart, sliceAtLineEnd, spanCps) {
  const localCps = [];
  const tokenStarts = [];
  const tokenEnds = [];
  let renderedLen = 0;

  for (const rendered of leftTokens) {
    tokenStarts.push(renderedLen);
    for (const rc of rendered) {
      localCps.push(rc);
      renderedLen++;
    }
    tokenEnds.push(renderedLen);
  }
  for (const rendered of rightTokens) {
    tokenStarts.push(renderedLen);
    for (const rc of rendered) {
      localCps.push(rc);
      renderedLen++;
    }
    tokenEnds.push(renderedLen);
  }

  if (sliceAtLineStart && sliceAtLineEnd && localCps.length <= MAX_EVIDENCE_LEN) {
    return localCps.join('');
  }

  const startTokenIdx = leftTokens.length;
  const endTokenOffset = startTokenIdx + spanCps;
  const rStart = tokenStarts[startTokenIdx];
  const rEnd = endTokenOffset >= tokenEnds.length ? renderedLen : tokenEnds[endTokenOffset];

  const focusEnd = Math.min(rEnd, rStart + 80);
  const center = Math.floor((rStart + focusEnd) / 2);
  let winStart = Math.max(0, center - Math.floor(MAX_EVIDENCE_LEN / 2));
  if (winStart > rStart) {
    winStart = Math.max(0, rStart - 16);
  }

  const winEnd = Math.min(localCps.length, winStart + MAX_EVIDENCE_LEN);
  if (winEnd - winStart < MAX_EVIDENCE_LEN) {
    winStart = Math.max(0, winEnd - MAX_EVIDENCE_LEN);
  }

  const hasLeft = !sliceAtLineStart || winStart > 0;
  const hasRight = !sliceAtLineEnd || winEnd < localCps.length;
  const leftEllipsis = hasLeft ? '...' : '';
  const rightEllipsis = hasRight ? '...' : '';
  const budget = MAX_EVIDENCE_LEN - leftEllipsis.length - rightEllipsis.length;

  let sliceStart = winStart + (hasLeft ? 3 : 0);
  if (sliceStart > rStart) {
    sliceStart = rStart;
  }
  const sliceEnd = Math.min(localCps.length, sliceStart + budget);

  return leftEllipsis + localCps.slice(sliceStart, sliceEnd).join('') + rightEllipsis;
}

function formatEvidenceRaw(rawLine, lineStart, lineEnd, startU, spanCps) {
  const isStr = typeof rawLine === 'string';
  if (!isStr) {
    if (rawLine.length === 0) return '';
    const startIdx = Math.max(0, Math.min(rawLine.length - 1, startU));
    const endIdx = Math.max(startIdx, Math.min(rawLine.length - 1, startU + Math.max(0, spanCps)));
    const leftTokens = [];
    let leftRenderedLen = 0;
    let sliceLo = startIdx;
    while (sliceLo > 0 && leftRenderedLen < MAX_EVIDENCE_LEN) {
      sliceLo--;
      const ch = rawLine[sliceLo];
      const rendered = renderCodePoint(ch);
      leftTokens.push(rendered);
      leftRenderedLen += rendered === ch ? 1 : rendered.length;
    }
    leftTokens.reverse();

    const rightTokens = [];
    let rightRenderedLen = 0;
    let sliceHi = startIdx;
    while (sliceHi < rawLine.length && rightRenderedLen <= MAX_EVIDENCE_LEN) {
      const ch = rawLine[sliceHi];
      const rendered = renderCodePoint(ch);
      rightTokens.push(rendered);
      rightRenderedLen += rendered === ch ? 1 : rendered.length;
      sliceHi++;
    }

    return renderEvidenceTokens(
      leftTokens,
      rightTokens,
      sliceLo === 0,
      sliceHi === rawLine.length,
      endIdx - startIdx
    );
  }

  if (lineEnd <= lineStart) return '';
  let clampedStart = Math.max(lineStart, startU);
  if (clampedStart >= lineEnd) {
    clampedStart = lineEnd - prevChBounded(rawLine, lineStart, lineEnd).length;
  }

  // Render only a bounded window around the finding so long lines with many
  // findings remain O(1) per finding instead of O(lineLength).
  const leftTokens = [];
  let leftRenderedLen = 0;
  let loPos = clampedStart;
  while (loPos > lineStart && leftRenderedLen < MAX_EVIDENCE_LEN) {
    const ch = prevChBounded(rawLine, lineStart, loPos);
    loPos -= ch.length;
    const rendered = renderCodePoint(ch);
    leftTokens.push(rendered);
    leftRenderedLen += rendered === ch ? 1 : rendered.length;
  }
  leftTokens.reverse();

  const rightTokens = [];
  let rightRenderedLen = 0;
  let hiPos = clampedStart;
  while (hiPos < lineEnd && rightRenderedLen <= MAX_EVIDENCE_LEN) {
    const cp = rawLine.codePointAt(hiPos);
    const step = cp > 0xFFFF && hiPos + 1 < lineEnd ? 2 : 1;
    const ch = rawLine.slice(hiPos, hiPos + step);
    const rendered = renderCodePoint(ch);
    rightTokens.push(rendered);
    rightRenderedLen += rendered === ch ? 1 : rendered.length;
    hiPos += step;
  }

  return renderEvidenceTokens(
    leftTokens,
    rightTokens,
    loPos === lineStart,
    hiPos === lineEnd,
    Math.max(0, spanCps)
  );
}

function prevChBounded(str, lineStart, idx) {
  if (idx <= lineStart) return '';
  const lo = str.charCodeAt(idx - 1);
  if (lo >= 0xDC00 && lo <= 0xDFFF && idx - 2 >= lineStart) {
    const hi = str.charCodeAt(idx - 2);
    if (hi >= 0xD800 && hi <= 0xDBFF) {
      return str.slice(idx - 2, idx);
    }
  }
  return str[idx - 1];
}

export function formatEvidence(lineOrCps, startCol, endCol = startCol) {
  if (typeof lineOrCps !== 'string') {
    const startIdx = Math.max(0, Math.min(lineOrCps.length - 1, startCol - 1));
    const endIdx = Math.max(startIdx, Math.min(lineOrCps.length - 1, endCol - 1));
    return formatEvidenceRaw(lineOrCps, 0, lineOrCps.length, startIdx, endIdx - startIdx);
  }
  if (lineOrCps.length === 0) return '';
  let u = 0;
  let cpTarget = Math.max(0, startCol - 1);
  while (u < lineOrCps.length && cpTarget > 0) {
    const cp = lineOrCps.codePointAt(u);
    u += cp > 0xFFFF ? 2 : 1;
    cpTarget--;
  }
  if (u >= lineOrCps.length) {
    u = lineOrCps.length - prevChBounded(lineOrCps, 0, lineOrCps.length).length;
  }
  const spanCps = Math.max(0, endCol - Math.max(1, startCol));
  return formatEvidenceRaw(lineOrCps, 0, lineOrCps.length, u, spanCps);
}

const RGI_FLAG_TAGS = new Set(['gbeng', 'gbsct', 'gbwls']);

function isTagChar(cp) {
  return cp >= 0xE0000 && cp <= 0xE007F;
}

function decodeTagRun(cps) {
  let raw = '';
  for (const cp of cps) {
    if (cp === 0xE0001 || cp === 0xE007F) continue;
    const ascii = cp - 0xE0000;
    if (ascii >= 0 && ascii <= 0x7F) {
      raw += String.fromCharCode(ascii);
    }
  }
  return sanitizeMessageText(raw);
}

function isTagLowerLetter(cp) {
  return cp >= 0xE0061 && cp <= 0xE007A;
}

function matchEmojiTagSequenceRaw(rawLine, isStr, u, end) {
  if (cpAtRaw(rawLine, isStr, u) !== 0x1F3F4) return -1;
  const step = isStr ? 2 : 1;
  // Exempt ONLY the three RGI subdivision flags: gbeng, gbsct, gbwls (U+1F3F4 + 5 tag letters + U+E007F)
  if (u + 6 * step >= end) return -1;
  if (cpAtRaw(rawLine, isStr, u + 6 * step) !== 0xE007F) return -1;

  let sub = '';
  for (let k = 1; k <= 5; k++) {
    const cp = cpAtRaw(rawLine, isStr, u + k * step);
    if (!isTagLowerLetter(cp)) return -1;
    sub += String.fromCharCode(cp - 0xE0000);
  }
  return RGI_FLAG_TAGS.has(sub) ? u + 7 * step : -1;
}

function scanTw001Line(rawLine, start, end, lineIdx, file, findings) {
  const isStr = typeof rawLine === 'string';
  if (isStr) {
    const tagPos = rawLine.indexOf('\uDB40', start);
    if (tagPos === -1 || tagPos >= end) return;
  }
  let cap = null;
  const lineNum = lineIdx + 1;
  let u = start;
  let cpIdx = 0;
  while (u < end) {
    const cp = cpAtRaw(rawLine, isStr, u);
    const step = isStr && cp > 0xFFFF ? 2 : 1;
    if (cp === 0x1F3F4) {
      const nextU = matchEmojiTagSequenceRaw(rawLine, isStr, u, end);
      if (nextU !== -1) {
        u = nextU;
        cpIdx += 7;
        continue;
      }
    }
    if (isTagChar(cp)) {
      if (cap === null) cap = createLineRuleCap(RULES.GG001.id, file, findings);
      const startU = u;
      const startCp = cpIdx;
      const runCps = [];
      while (u < end) {
        const rcp = cpAtRaw(rawLine, isStr, u);
        if (!isTagChar(rcp)) break;
        runCps.push(rcp);
        u += isStr && rcp > 0xFFFF ? 2 : 1;
        cpIdx++;
      }
      const startCol = startCp + 1;
      const spanCps = cpIdx - startCp - 1;
      cap.add(
        lineNum,
        startCol,
        'high',
        () => ({
          rule: RULES.GG001.id,
          severity: 'high',
          file,
          line: lineNum,
          column: startCol,
          message: `Hidden tag text decodes to: "${decodeTagRun(runCps)}"`,
          evidence: formatEvidenceRaw(rawLine, start, end, startU, spanCps)
        }),
        () => formatEvidenceRaw(rawLine, start, end, startU, spanCps)
      );
      continue;
    }
    u += step;
    cpIdx++;
  }
  if (cap !== null) cap.flush();
}

export function detectGg001(linesCps, file) {
  const findings = [];
  for (let lineIdx = 0; lineIdx < linesCps.length; lineIdx++) {
    const line = linesCps[lineIdx];
    scanTw001Line(line, 0, line.length, lineIdx, file, findings);
  }
  return findings;
}

function scanTw002Line(rawLine, lineIdx, file, findings) {
  if (typeof rawLine === 'string' && !RE_HAS_BIDI.test(rawLine)) return;
  const lineCps = toLineCps(rawLine);
  const lineNum = lineIdx + 1;
  const cap = createLineRuleCap(RULES.GG002.id, file, findings);
  const stack = [];
  let isolateCount = 0;

  for (let i = 0; i < lineCps.length; i++) {
    const cp = lineCps[i].codePointAt(0);
    const ctrl = BIDI_CONTROLS.get(cp);
    if (!ctrl) continue;

    const col = i + 1;
    if (ctrl.role === 'open') {
      stack.push({ kind: ctrl.kind, cp, col, name: ctrl.name });
      if (ctrl.kind === 'isolate') isolateCount++;
    } else if (ctrl.kind === 'pdf') {
      const top = stack[stack.length - 1];
      if (top && (top.kind === 'embedding' || top.kind === 'override')) {
        stack.pop();
        if (top.kind === 'override') {
          cap.add(
            lineNum,
            top.col,
            'medium',
            () => ({
              rule: RULES.GG002.id,
              severity: 'medium',
              file,
              line: lineNum,
              column: top.col,
              message: 'bidi override: review',
              evidence: formatEvidence(lineCps, top.col, col)
            }),
            () => formatEvidence(lineCps, top.col, col)
          );
        }
      } else {
        cap.add(
          lineNum,
          col,
          'high',
          () => ({
            rule: RULES.GG002.id,
            severity: 'high',
            file,
            line: lineNum,
            column: col,
            message: `Unmatched bidi closer ${ctrl.name} (U+${formatHex(cp)})`,
            evidence: formatEvidence(lineCps, col, col)
          }),
          () => formatEvidence(lineCps, col, col)
        );
      }
    } else if (ctrl.kind === 'pdi') {
      if (isolateCount === 0) {
        cap.add(
          lineNum,
          col,
          'high',
          () => ({
            rule: RULES.GG002.id,
            severity: 'high',
            file,
            line: lineNum,
            column: col,
            message: `Unmatched bidi closer ${ctrl.name} (U+${formatHex(cp)})`,
            evidence: formatEvidence(lineCps, col, col)
          }),
          () => formatEvidence(lineCps, col, col)
        );
      } else {
        while (stack.length > 0 && stack[stack.length - 1].kind !== 'isolate') {
          const unclosed = stack.pop();
          cap.add(
            lineNum,
            unclosed.col,
            'high',
            () => ({
              rule: RULES.GG002.id,
              severity: 'high',
              file,
              line: lineNum,
              column: unclosed.col,
              message: `Unclosed bidi control ${unclosed.name} (U+${formatHex(unclosed.cp)})`,
              evidence: formatEvidence(lineCps, unclosed.col, col)
            }),
            () => formatEvidence(lineCps, unclosed.col, col)
          );
        }
        stack.pop(); // pop matching isolate
        isolateCount--;
      }
    }
  }

  for (const unclosed of stack) {
    cap.add(
      lineNum,
      unclosed.col,
      'high',
      () => ({
        rule: RULES.GG002.id,
        severity: 'high',
        file,
        line: lineNum,
        column: unclosed.col,
        message: `Unclosed bidi control ${unclosed.name} (U+${formatHex(unclosed.cp)})`,
        evidence: formatEvidence(lineCps, unclosed.col, unclosed.col)
      }),
      () => formatEvidence(lineCps, unclosed.col, unclosed.col)
    );
  }
  cap.flush();
}

export function detectGg002(linesCps, file) {
  const findings = [];
  for (let lineIdx = 0; lineIdx < linesCps.length; lineIdx++) {
    scanTw002Line(linesCps[lineIdx], lineIdx, file, findings);
  }
  return findings;
}

export const GG006_WINDOW_SIZE = 50;
export const GG006_MEDIUM_JOINERS = 15;
export const GG006_HIGH_JOINERS = 32;
export const GG006_LINE_RUN_LIMIT = 20;

function isTw004Char(cp, lineIdx, cpIdx) {
  if (!GG004_NAMES.has(cp)) return false;
  if (cp === 0xFEFF && lineIdx === 0 && cpIdx === 0) return false;
  return true;
}

function isJoiner(cp) {
  return cp === 0x200C || cp === 0x200D;
}

// Bit flags in SCRIPT_BMP_CACHE:
// bit 0 (1): joiner-script checked, bit 1 (2): is joiner script
// bit 2 (4): zwsp-script checked,   bit 3 (8): is zwsp script
const SCRIPT_BMP_CACHE = new Uint8Array(65536);
const JOINER_SCRIPT_ASTRAL_CACHE = new Map();

function getScriptFlagsBmp(cp) {
  let flags = SCRIPT_BMP_CACHE[cp];
  if ((flags & 1) === 0) {
    const ch = String.fromCharCode(cp);
    flags |= 1 | (RE_JOINER_SCRIPT.test(ch) ? 2 : 0);
    if (cp >= 0x0E00) {
      flags |= 4 | (RE_ZWSP_SCRIPT.test(ch) ? 8 : 0);
    }
    SCRIPT_BMP_CACHE[cp] = flags;
  }
  return flags;
}

function isJoinerScriptCp(cp) {
  // All scripts in RE_JOINER_SCRIPT begin at U+0600 (Arabic) or higher.
  if (cp < 0x0600) return false;
  if (cp <= 0xFFFF) {
    return (getScriptFlagsBmp(cp) & 2) !== 0;
  }
  let cached = JOINER_SCRIPT_ASTRAL_CACHE.get(cp);
  if (cached === undefined) {
    cached = RE_JOINER_SCRIPT.test(String.fromCodePoint(cp));
    JOINER_SCRIPT_ASTRAL_CACHE.set(cp, cached);
  }
  return cached;
}

function isZwspScriptCp(cp) {
  // Thai, Lao, Khmer, Myanmar, Tibetan, Javanese, Balinese are all BMP >= U+0E00.
  if (cp < 0x0E00 || cp > 0xFFFF) return false;
  let flags = SCRIPT_BMP_CACHE[cp];
  if ((flags & 4) === 0) {
    flags |= 4 | (RE_ZWSP_SCRIPT.test(String.fromCharCode(cp)) ? 8 : 0);
    SCRIPT_BMP_CACHE[cp] = flags;
  }
  return (flags & 8) !== 0;
}

function isJoinerScriptChar(ch, cp = ch.codePointAt(0)) {
  if (cp === undefined) return false;
  return isJoinerScriptCp(cp);
}

function cpAtRaw(rawLine, isStr, idx) {
  return isStr ? rawLine.codePointAt(idx) : rawLine[idx].codePointAt(0);
}

function chAtRaw(rawLine, isStr, idx) {
  if (idx < 0 || idx >= rawLine.length) return '';
  if (!isStr) return rawLine[idx];
  const code = rawLine.charCodeAt(idx);
  if (code < 0xD800 || code > 0xDBFF) return rawLine[idx];
  const cp = rawLine.codePointAt(idx);
  return rawLine.slice(idx, idx + (cp > 0xFFFF ? 2 : 1));
}

function prevChAtRaw(rawLine, isStr, idx) {
  if (idx <= 0) return '';
  if (!isStr) return rawLine[idx - 1];
  const lo = rawLine.charCodeAt(idx - 1);
  if (lo >= 0xDC00 && lo <= 0xDFFF && idx >= 2) {
    const hi = rawLine.charCodeAt(idx - 2);
    if (hi >= 0xD800 && hi <= 0xDBFF) {
      return rawLine.slice(idx - 2, idx);
    }
  }
  return rawLine[idx - 1];
}

function prevCpAtRaw(rawLine, isStr, start, idx) {
  if (idx <= start) return -1;
  if (!isStr) return rawLine[idx - 1].codePointAt(0);
  const lo = rawLine.charCodeAt(idx - 1);
  if (lo >= 0xDC00 && lo <= 0xDFFF && idx - 2 >= start) {
    const hi = rawLine.charCodeAt(idx - 2);
    if (hi >= 0xD800 && hi <= 0xDBFF) {
      return ((hi - 0xD800) << 10) + (lo - 0xDC00) + 0x10000;
    }
  }
  return lo;
}

const EMOJI_PREV_CACHE = new Map();
const EXTENDED_PICTOGRAPHIC_CACHE = new Map();

function isEmojiPrevCp(cp) {
  let cached = EMOJI_PREV_CACHE.get(cp);
  if (cached === undefined) {
    cached = RE_EMOJI_PREV.test(String.fromCodePoint(cp));
    EMOJI_PREV_CACHE.set(cp, cached);
  }
  return cached;
}

function isExtendedPictographicCp(cp) {
  let cached = EXTENDED_PICTOGRAPHIC_CACHE.get(cp);
  if (cached === undefined) {
    cached = RE_EXTENDED_PICTOGRAPHIC.test(String.fromCodePoint(cp));
    EXTENDED_PICTOGRAPHIC_CACHE.set(cp, cached);
  }
  return cached;
}

function isEmojiZwjContextRaw(rawLine, isStr, start, end, idx) {
  if (cpAtRaw(rawLine, isStr, idx) !== 0x200D) return false;
  if (idx <= start || idx + 1 >= end) return false;
  const prevCp = prevCpAtRaw(rawLine, isStr, start, idx);
  const nextCp = cpAtRaw(rawLine, isStr, idx + 1);
  return isEmojiPrevCp(prevCp) && isExtendedPictographicCp(nextCp);
}

function isJoinerScriptContextRaw(rawLine, isStr, start, end, startIdx, endIdx) {
  const prevCp = prevCpAtRaw(rawLine, isStr, start, startIdx);
  if (prevCp >= 0x0600 && isJoinerScriptCp(prevCp)) return true;
  if (endIdx < end) {
    const nextCp = cpAtRaw(rawLine, isStr, endIdx);
    if (nextCp >= 0x0600 && isJoinerScriptCp(nextCp)) return true;
  }
  return false;
}

function isZwspScriptContextRaw(rawLine, isStr, start, end, startIdx, endIdx) {
  const prevCp = prevCpAtRaw(rawLine, isStr, start, startIdx);
  if (prevCp < 0x0E00 || !isZwspScriptCp(prevCp)) return false;
  if (endIdx >= end) return false;
  const nextCp = cpAtRaw(rawLine, isStr, endIdx);
  return nextCp >= 0x0E00 && isZwspScriptCp(nextCp);
}

function isExemptOrScriptJoinerRunRaw(rawLine, isStr, start, lineEnd, idx, runEnd) {
  const cp = cpAtRaw(rawLine, isStr, idx);
  if (isJoiner(cp)) {
    let k = idx + 1;
    while (k < runEnd && isJoiner(cpAtRaw(rawLine, isStr, k))) {
      k++;
    }
    const joinerRunLen = k - idx;
    if (joinerRunLen >= 2) {
      return isJoinerScriptContextRaw(rawLine, isStr, start, lineEnd, idx, k);
    }
    return isEmojiZwjContextRaw(rawLine, isStr, start, lineEnd, idx) || isJoinerScriptContextRaw(rawLine, isStr, start, lineEnd, idx, k);
  }
  if (cp === 0x200B) {
    let k = idx + 1;
    while (k < runEnd && cpAtRaw(rawLine, isStr, k) === 0x200B) {
      k++;
    }
    return isZwspScriptContextRaw(rawLine, isStr, start, lineEnd, idx, k);
  }
  return false;
}

function getJoinerSlotRaw(rawLine, isStr, start, idx, scriptCount, checkZwsp = false) {
  const prevCp = prevCpAtRaw(rawLine, isStr, start, idx);
  if (checkZwsp ? isZwspScriptCp(prevCp) : (prevCp >= 0x0600 && isJoinerScriptCp(prevCp))) {
    return scriptCount - 1;
  }
  return scriptCount;
}

function buildTw004Finding(rawLine, isStr, lineStart, lineEnd, subStartU, subEndU, subStartCp, subEndCp, file, lineNum) {
  const subLen = subEndCp - subStartCp;
  const startCol = subStartCp + 1;
  let message;
  if (subLen === 1) {
    const singleCp = cpAtRaw(rawLine, isStr, subStartU);
    message = `Suspicious invisible character U+${formatHex(singleCp)} ${GG004_NAMES.get(singleCp)}`;
  } else {
    const codes = [];
    let p = subStartU;
    while (p < subEndU) {
      const cp = cpAtRaw(rawLine, isStr, p);
      codes.push(`U+${formatHex(cp)}`);
      p += isStr && cp > 0xFFFF ? 2 : 1;
    }
    message = `Suspicious invisible characters (${subLen}): ${codes.join(', ')}`;
  }
  return {
    rule: RULES.GG004.id,
    severity: 'medium',
    file,
    line: lineNum,
    column: startCol,
    message,
    evidence: formatEvidenceRaw(rawLine, lineStart, lineEnd, subStartU, subLen - 1)
  };
}

function flushTw006LineRuns(file, lineRuns, findings) {
  if (lineRuns.length === 0) return;

  if (lineRuns.length > GG006_LINE_RUN_LIMIT) {
    const first = lineRuns[0];
    const hasZwsp = lineRuns.some((r) => r.kind === 'zwsp');
    const hasJoiner = lineRuns.some((r) => r.kind !== 'zwsp');
    const desc = hasZwsp && !hasJoiner
      ? 'Zero-width space anomaly'
      : 'Joiner anomaly';
    const noun = hasZwsp && !hasJoiner
      ? 'consecutive U+200B runs in word-break script context'
      : 'consecutive zero-width joiner runs in joiner-script context';
    findings.push({
      rule: RULES.GG006.id,
      severity: 'medium',
      file,
      line: first.lineNum,
      column: first.startCol,
      message: `${desc}: ${lineRuns.length} ${noun} on this line (first at column ${first.startCol})`,
      evidence: formatEvidenceRaw(first.rawLine, first.lineStart, first.lineEnd, first.startU, first.endCol - first.startCol)
    });
    return;
  }

  for (const run of lineRuns) {
    const message = run.kind === 'zwsp'
      ? `Zero-width space anomaly: ${run.joinerRunLen} consecutive U+200B characters in word-break script context`
      : `Joiner anomaly: ${run.joinerRunLen} consecutive zero-width joiners in joiner-script context`;
    findings.push({
      rule: RULES.GG006.id,
      severity: 'medium',
      file,
      line: run.lineNum,
      column: run.startCol,
      message,
      evidence: formatEvidenceRaw(run.rawLine, run.lineStart, run.lineEnd, run.startU, run.endCol - run.startCol)
    });
  }
}

function createTw006Tracker(file, findings, sourceRef, zwsp = false) {
  let cap = 512;
  let mask = cap - 1;
  let slots = new Int32Array(cap);
  let lineIdxs = new Int32Array(cap);
  let cols = new Int32Array(cap);
  let kindArr = new Uint8Array(cap); // 0=joinerRun, 1=singleJoiner, 2=singleZwsp, 3=zwspRun
  let lineStartsArr = new Int32Array(cap);
  let lineEndsArr = new Int32Array(cap);
  let startUsArr = new Int32Array(cap);
  const tw006Runs = [];
  const densityCap = createLineRuleCap(RULES.GG006.id, file, findings);

  let bufBase = 0;
  let totalSj = 0;
  let globalLeft = 0;
  let sjIdx = 0;
  let runIdx = 0;
  let joinersExempted = 0;
  let invisibleExempted = 0;
  let currentLineIdx = -1;
  let lineRuns = [];

  let regStart = -1;
  let regEnd = -1;
  let regFirstLineIdx = -1;
  let regFirstStart = 0;
  let regFirstEnd = 0;
  let regFirstStartU = 0;
  let regFirstCol = -1;
  let regEndCol = -1;

  function getLineForEvidence(lineIdx) {
    return typeof sourceRef === 'string' ? sourceRef : sourceRef[lineIdx];
  }

  function pushOutsideRun(run) {
    if (run.lineIdx !== currentLineIdx) {
      flushTw006LineRuns(file, lineRuns, findings);
      lineRuns = [];
      currentLineIdx = run.lineIdx;
    }
    lineRuns.push(run);
  }

  function finalizeOutsidePrefix(untilIdx) {
    while (sjIdx < untilIdx) {
      const k = kindArr[sjIdx & mask];
      if (k === 1) joinersExempted++;
      else if (k === 2) invisibleExempted++;
      sjIdx++;
    }
    while (runIdx < tw006Runs.length && tw006Runs[runIdx].scriptJoinerEndIdx < untilIdx) {
      pushOutsideRun(tw006Runs[runIdx]);
      runIdx++;
    }
  }

  function startRegion(startIdx, endIdx) {
    regStart = startIdx;
    regEnd = endIdx;
    const firstSlotIdx = startIdx & mask;
    regFirstLineIdx = lineIdxs[firstSlotIdx];
    regFirstStart = lineStartsArr[firstSlotIdx];
    regFirstEnd = lineEndsArr[firstSlotIdx];
    regFirstStartU = startUsArr[firstSlotIdx];
    regFirstCol = cols[firstSlotIdx];
    let lastSame = startIdx;
    while (lastSame + 1 <= endIdx && lineIdxs[(lastSame + 1) & mask] === regFirstLineIdx) {
      lastSame++;
    }
    regEndCol = cols[lastSame & mask];
  }

  function emitActiveRegion() {
    finalizeOutsidePrefix(regStart);
    sjIdx = Math.max(sjIdx, regEnd + 1);
    let regionRunCount = 0;
    while (runIdx < tw006Runs.length && tw006Runs[runIdx].scriptJoinerStartIdx <= regEnd) {
      regionRunCount++;
      runIdx++;
    }
    const count = regEnd - regStart + 1;
    const severity = count >= GG006_HIGH_JOINERS ? 'high' : 'medium';
    const runDetail = regionRunCount > 0
      ? `, ${regionRunCount} consecutive ${zwsp ? 'zero-width' : 'joiner'} ${regionRunCount === 1 ? 'run' : 'runs'}`
      : '';
    const message = zwsp
      ? severity === 'high'
        ? `Sustained abnormal zero-width space density (${count} characters${runDetail} in script text): possible hidden payload`
        : `Abnormal zero-width space density (${count} characters${runDetail} in script text): review`
      : severity === 'high'
        ? `Sustained abnormal joiner density (${count} joiners${runDetail} in joiner-script text): possible hidden payload`
        : `Abnormal joiner density (${count} joiners${runDetail} in joiner-script text): review`;

    const lineNum = regFirstLineIdx + 1;
    const firstCol = regFirstCol;
    const spanCps = regEndCol - regFirstCol;
    const lineRef = getLineForEvidence(regFirstLineIdx);
    const lStart = regFirstStart;
    const lEnd = regFirstEnd;
    const lStartU = regFirstStartU;
    densityCap.add(
      lineNum,
      firstCol,
      severity,
      () => ({
        rule: RULES.GG006.id,
        severity,
        file,
        line: lineNum,
        column: firstCol,
        message,
        evidence: formatEvidenceRaw(lineRef, lStart, lEnd, lStartU, spanCps)
      }),
      () => formatEvidenceRaw(lineRef, lStart, lEnd, lStartU, spanCps)
    );
    regStart = -1;
    regEnd = -1;
  }

  function ensureCapacity() {
    if (totalSj - bufBase < cap) return;
    if (globalLeft > bufBase) {
      if (regStart === -1) {
        finalizeOutsidePrefix(globalLeft);
      } else {
        finalizeOutsidePrefix(regStart);
        sjIdx = Math.max(sjIdx, globalLeft);
      }
      bufBase = globalLeft;
      if (totalSj - bufBase < cap) return;
    }

    const newCap = cap * 2;
    const newMask = newCap - 1;
    const newSlots = new Int32Array(newCap);
    const newLineIdxs = new Int32Array(newCap);
    const newCols = new Int32Array(newCap);
    const newKindArr = new Uint8Array(newCap);
    const newLineStarts = new Int32Array(newCap);
    const newLineEnds = new Int32Array(newCap);
    const newStartUs = new Int32Array(newCap);
    for (let idx = bufBase; idx < totalSj; idx++) {
      const oldPos = idx & mask;
      const newPos = idx & newMask;
      newSlots[newPos] = slots[oldPos];
      newLineIdxs[newPos] = lineIdxs[oldPos];
      newCols[newPos] = cols[oldPos];
      newKindArr[newPos] = kindArr[oldPos];
      newLineStarts[newPos] = lineStartsArr[oldPos];
      newLineEnds[newPos] = lineEndsArr[oldPos];
      newStartUs[newPos] = startUsArr[oldPos];
    }
    cap = newCap;
    mask = newMask;
    slots = newSlots;
    lineIdxs = newLineIdxs;
    cols = newCols;
    kindArr = newKindArr;
    lineStartsArr = newLineStarts;
    lineEndsArr = newLineEnds;
    startUsArr = newStartUs;
  }

  return {
    get count() {
      return totalSj;
    },
    pushJoiner(slot, lineIdx, col, kind, lineStart, lineEnd, startU) {
      ensureCapacity();
      const right = totalSj++;
      const pos = right & mask;
      slots[pos] = slot;
      lineIdxs[pos] = lineIdx;
      cols[pos] = col;
      kindArr[pos] = kind;
      lineStartsArr[pos] = lineStart;
      lineEndsArr[pos] = lineEnd;
      startUsArr[pos] = startU;

      while (slot - slots[globalLeft & mask] >= GG006_WINDOW_SIZE) {
        globalLeft++;
      }

      const windowCount = right - globalLeft + 1;
      if (windowCount >= GG006_MEDIUM_JOINERS) {
        if (regStart === -1) {
          startRegion(globalLeft, right);
        } else if (globalLeft <= regEnd) {
          for (let k = regEnd + 1; k <= right; k++) {
            const bi = k & mask;
            if (lineIdxs[bi] === regFirstLineIdx) {
              regEndCol = cols[bi];
            }
          }
          regEnd = right;
        } else {
          emitActiveRegion();
          startRegion(globalLeft, right);
        }
      }
    },
    pushRun(run) {
      tw006Runs.push(run);
    },
    finish() {
      if (regStart !== -1) {
        emitActiveRegion();
      }
      densityCap.flush();
      finalizeOutsidePrefix(totalSj);
      while (runIdx < tw006Runs.length) {
        pushOutsideRun(tw006Runs[runIdx]);
        runIdx++;
      }
      flushTw006LineRuns(file, lineRuns, findings);
      return { joinersExempted, invisibleExempted };
    }
  };
}

function createInvisibleAndJoinersScanner(file, sourceRef) {
  const findings = [];
  let scatteredCount = 0;
  let firstScattered = null;
  let joinerScriptCount = 0;
  let zwspScriptCount = 0;
  const tw006 = createTw006Tracker(file, findings, sourceRef);
  const zwspTracker = createTw006Tracker(file, findings, sourceRef, true);
  const tw003Cap = createLineRuleCap(RULES.GG003.id, file, findings);
  const tw004Cap = createLineRuleCap(RULES.GG004.id, file, findings);

  function recordTw003Run(rawLine, start, end, lineNum, runStartU, startCol, runLen) {
    if (tw003Cap.canEmitDirect(lineNum)) {
      findings.push({
        rule: RULES.GG003.id,
        severity: 'high',
        file,
        line: lineNum,
        column: startCol,
        message: `Zero-width payload: run of ${runLen} consecutive invisible characters`,
        evidence: formatEvidenceRaw(rawLine, start, end, runStartU, runLen - 1)
      });
    } else if (tw003Cap.recordOverflow(lineNum, startCol, 'high')) {
      tw003Cap.setOverflowEvidence(formatEvidenceRaw(rawLine, start, end, runStartU, runLen - 1));
    }
  }

  function recordTw004Run(rawLine, isStr, start, end, subStartU, subEndU, subStartCp, subEndCp, lineNum) {
    const startCol = subStartCp + 1;
    if (tw004Cap.canEmitDirect(lineNum)) {
      findings.push(buildTw004Finding(rawLine, isStr, start, end, subStartU, subEndU, subStartCp, subEndCp, file, lineNum));
    } else if (tw004Cap.recordOverflow(lineNum, startCol, 'medium')) {
      tw004Cap.setOverflowEvidence(formatEvidenceRaw(rawLine, start, end, subStartU, subEndCp - subStartCp - 1));
    }
  }

  function feedLine(rawLine, start, end, lineIdx) {
    const isStr = typeof rawLine === 'string';
    const lineNum = lineIdx + 1;
    let u = start;
    let cpIdx = 0;

    while (u < end) {
      const cp = cpAtRaw(rawLine, isStr, u);
      const step = isStr && cp > 0xFFFF ? 2 : 1;

      if (cp >= 0x0600 && isJoinerScriptCp(cp)) joinerScriptCount++;
      if (cp >= 0x0E00 && isZwspScriptCp(cp)) zwspScriptCount++;

      if (!isTw004Char(cp, lineIdx, cpIdx)) {
        u += step;
        cpIdx++;
        continue;
      }

      const runStartU = u;
      const runStartCp = cpIdx;
      while (u < end) {
        const rcp = cpAtRaw(rawLine, isStr, u);
        if (!isTw004Char(rcp, lineIdx, cpIdx)) break;
        u += isStr && rcp > 0xFFFF ? 2 : 1;
        cpIdx++;
      }
      const runEndU = u;
      const runEndCp = cpIdx;
      const runLen = runEndCp - runStartCp;

      if (runLen >= 4) {
        recordTw003Run(rawLine, start, end, lineNum, runStartU, runStartCp + 1, runLen);
        continue;
      }

      let jU = runStartU;
      let jCp = runStartCp;
      while (jU < runEndU) {
        const subCp = cpAtRaw(rawLine, isStr, jU);
        const subStep = isStr && subCp > 0xFFFF ? 2 : 1;
        if (isJoiner(subCp)) {
          let kU = jU + subStep;
          let kCp = jCp + 1;
          while (kU < runEndU) {
            const kcp = cpAtRaw(rawLine, isStr, kU);
            if (!isJoiner(kcp)) break;
            kU += isStr && kcp > 0xFFFF ? 2 : 1;
            kCp++;
          }
          const joinerRunLen = kCp - jCp;
          const inScript = isJoinerScriptContextRaw(rawLine, isStr, start, end, jU, kU);

          if (joinerRunLen >= 2 && inScript) {
            const startCol = jCp + 1;
            const scriptJoinerStartIdx = tw006.count;
            const slot = getJoinerSlotRaw(rawLine, isStr, start, jU, joinerScriptCount, false);
            let mU = jU;
            for (let m = jCp; m < kCp; m++) {
              const mcp = cpAtRaw(rawLine, isStr, mU);
              tw006.pushJoiner(slot, lineIdx, m + 1, 0, start, end, mU);
              mU += isStr && mcp > 0xFFFF ? 2 : 1;
            }
            tw006.pushRun({
              kind: 'joiner',
              lineIdx,
              lineNum,
              rawLine,
              lineStart: start,
              lineEnd: end,
              startU: jU,
              startCol,
              endCol: kCp,
              joinerRunLen,
              scriptJoinerStartIdx,
              scriptJoinerEndIdx: tw006.count - 1
            });
            jU = kU;
            jCp = kCp;
            continue;
          }

          if (joinerRunLen === 1) {
            if (isEmojiZwjContextRaw(rawLine, isStr, start, end, jU)) {
              jU = kU;
              jCp = kCp;
              continue;
            }
            if (inScript) {
              const slot = getJoinerSlotRaw(rawLine, isStr, start, jU, joinerScriptCount, false);
              tw006.pushJoiner(slot, lineIdx, jCp + 1, 1, start, end, jU);
              jU = kU;
              jCp = kCp;
              continue;
            }
          }
        } else if (subCp === 0x200B) {
          let kU = jU + subStep;
          let kCp = jCp + 1;
          while (kU < runEndU && cpAtRaw(rawLine, isStr, kU) === 0x200B) {
            kU += 1;
            kCp++;
          }
          const zwspRunLen = kCp - jCp;
          const inZwspScript = isZwspScriptContextRaw(rawLine, isStr, start, end, jU, kU);
          if (inZwspScript) {
            const slot = getJoinerSlotRaw(rawLine, isStr, start, jU, zwspScriptCount, true);
            if (zwspRunLen >= 2) {
              const startCol = jCp + 1;
              const scriptJoinerStartIdx = zwspTracker.count;
              let mU = jU;
              for (let m = jCp; m < kCp; m++) {
                zwspTracker.pushJoiner(slot, lineIdx, m + 1, 3, start, end, mU);
                mU += 1;
              }
              zwspTracker.pushRun({
                kind: 'zwsp',
                lineIdx,
                lineNum,
                rawLine,
                lineStart: start,
                lineEnd: end,
                startU: jU,
                startCol,
                endCol: kCp,
                joinerRunLen: zwspRunLen,
                scriptJoinerStartIdx,
                scriptJoinerEndIdx: zwspTracker.count - 1
              });
            } else {
              zwspTracker.pushJoiner(slot, lineIdx, jCp + 1, 2, start, end, jU);
            }
            jU = kU;
            jCp = kCp;
            continue;
          }
        }

        const subStartU = jU;
        const subStartCp = jCp;
        while (jU < runEndU && !isExemptOrScriptJoinerRunRaw(rawLine, isStr, start, end, jU, runEndU)) {
          const jcp = cpAtRaw(rawLine, isStr, jU);
          jU += isStr && jcp > 0xFFFF ? 2 : 1;
          jCp++;
        }
        const subEndU = jU;
        const subEndCp = jCp;
        const subLen = subEndCp - subStartCp;
        const startCol = subStartCp + 1;
        if (firstScattered === null) {
          firstScattered = { rawLine, lineStart: start, lineEnd: end, startU: subStartU, spanCps: subLen - 1, lineNum, startCol };
        }
        scatteredCount += subLen;
        recordTw004Run(rawLine, isStr, start, end, subStartU, subEndU, subStartCp, subEndCp, lineNum);
      }
    }
  }

  function finish() {
    tw003Cap.flush();
    tw004Cap.flush();
    if (scatteredCount >= 8 && firstScattered !== null) {
      findings.push({
        rule: RULES.GG003.id,
        severity: 'high',
        file,
        line: firstScattered.lineNum,
        column: firstScattered.startCol,
        message: `${scatteredCount} scattered invisible characters: possible hidden payload`,
        evidence: formatEvidenceRaw(
          firstScattered.rawLine,
          firstScattered.lineStart,
          firstScattered.lineEnd,
          firstScattered.startU,
          firstScattered.spanCps
        )
      });
    }

    const { joinersExempted } = tw006.finish();
    const { invisibleExempted } = zwspTracker.finish();
    return { findings, joinersExempted, invisibleExempted };
  }

  return { feedLine, finish };
}

export function detectInvisibleAndJoiners(linesCps, file) {
  const scanner = createInvisibleAndJoinersScanner(file, linesCps);
  for (let lineIdx = 0; lineIdx < linesCps.length; lineIdx++) {
    const line = linesCps[lineIdx];
    scanner.feedLine(line, 0, line.length, lineIdx);
  }
  return scanner.finish();
}

export function detectGg003AndTw004(linesCps, file) {
  return detectInvisibleAndJoiners(linesCps, file).findings;
}

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function variationSelectorByte(cp) {
  if (cp >= 0xFE00 && cp <= 0xFE0F) return cp - 0xFE00;
  if (cp >= 0xE0100 && cp <= 0xE01EF) return cp - 0xE0100 + 16;
  return -1;
}

function isIdeographicVariationSelector(cp) {
  return cp >= 0xE0100 && cp <= 0xE01EF;
}

function classifyVariationSelectorRaw(rawLine, isStr, start, u, cp) {
  if (variationSelectorByte(cp) === -1) return null;
  if (u === start) return 'high';
  const prev = prevChAtRaw(rawLine, isStr, u);
  if ((cp === 0xFE0E || cp === 0xFE0F) && RE_EMOJI.test(prev)) {
    return 'exempt';
  }
  if (isIdeographicVariationSelector(cp) && RE_HAN.test(prev)) {
    return 'han-ivs';
  }
  if (cp >= 0xFE00 && cp <= 0xFE0D && RE_VISIBLE_BASE.test(prev)) {
    return 'medium';
  }
  return 'high';
}

function hasHiddenAsciiPayload(bytes) {
  let runLen = 0;
  let letterCount = 0;
  for (const b of bytes) {
    if (b >= 0x20 && b <= 0x7E) {
      runLen++;
      if ((b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A)) {
        letterCount++;
      }
      if (runLen >= 4 && letterCount >= 2) {
        return true;
      }
    } else {
      runLen = 0;
      letterCount = 0;
    }
  }
  return false;
}

function findHiddenAsciiRanges(bytes) {
  const ranges = [];
  let runStart = -1;
  let letterCount = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b >= 0x20 && b <= 0x7E) {
      if (runStart === -1) {
        runStart = i;
        letterCount = 0;
      }
      if ((b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A)) {
        letterCount++;
      }
    } else {
      if (runStart !== -1 && i - runStart >= 4 && letterCount >= 2) {
        ranges.push([runStart, i]);
      }
      runStart = -1;
      letterCount = 0;
    }
  }
  if (runStart !== -1 && bytes.length - runStart >= 4 && letterCount >= 2) {
    ranges.push([runStart, bytes.length]);
  }
  return ranges;
}

function getContributingHanRegions(hanRegions, hanBytes) {
  if (hanRegions.length === 0) return [];
  const ranges = findHiddenAsciiRanges(hanBytes);
  if (ranges.length === 0) return [];
  const contributing = [];
  let rIdx = 0;
  for (const region of hanRegions) {
    while (rIdx < ranges.length && ranges[rIdx][1] <= region.byteStart) {
      rIdx++;
    }
    if (rIdx < ranges.length && ranges[rIdx][0] < region.byteEnd) {
      contributing.push(region);
    }
  }
  return contributing;
}

function decodeUtf8Bytes(bytes) {
  let decoded;
  try {
    decoded = UTF8_FATAL_DECODER.decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
  if (!decoded) return null;
  return sanitizeMessageText(decoded);
}

function createTw005Buckets() {
  return {
    medium: {
      bytes: [],
      firstLineIdx: -1,
      firstRawLine: null,
      firstLineStart: 0,
      firstLineEnd: 0,
      firstStartU: 0,
      firstStartCol: -1,
      firstEndCol: -1
    },
    nonHanHighChunks: [],
    hanRegions: [],
    hanBytes: []
  };
}

function finalizeTw005Buckets(buckets) {
  const highBucket = {
    bytes: [],
    firstLineIdx: -1,
    firstRawLine: null,
    firstLineStart: 0,
    firstLineEnd: 0,
    firstStartU: 0,
    firstStartCol: -1,
    firstEndCol: -1
  };
  const contributingHan = getContributingHanRegions(buckets.hanRegions, buckets.hanBytes);
  if (contributingHan.length === 0 && buckets.nonHanHighChunks.length === 0) {
    return { high: highBucket, medium: buckets.medium };
  }

  let items;
  if (contributingHan.length === 0) {
    items = buckets.nonHanHighChunks;
  } else if (buckets.nonHanHighChunks.length === 0) {
    items = contributingHan;
  } else {
    items = [...buckets.nonHanHighChunks, ...contributingHan];
    items.sort((a, b) => a.lineIdx - b.lineIdx || a.startCol - b.startCol);
  }

  const first = items[0];
  highBucket.firstLineIdx = first.lineIdx;
  highBucket.firstRawLine = first.rawLine;
  highBucket.firstLineStart = first.lineStart;
  highBucket.firstLineEnd = first.lineEnd;
  highBucket.firstStartU = first.startU;
  highBucket.firstStartCol = first.startCol;
  highBucket.firstEndCol = first.endCol;

  for (const item of items) {
    if (item.bytes) {
      for (const b of item.bytes) highBucket.bytes.push(b);
    } else {
      for (let i = item.byteStart; i < item.byteEnd; i++) {
        highBucket.bytes.push(buckets.hanBytes[i]);
      }
    }
  }
  return { high: highBucket, medium: buckets.medium };
}

function buildTw005Finding(bucket, severity, file) {
  if (bucket.bytes.length === 0) return null;
  const countLabel = `${bucket.bytes.length} ${bucket.bytes.length === 1 ? 'selector' : 'selectors'}`;
  const decoded = decodeUtf8Bytes(bucket.bytes);
  let message;
  if (severity === 'medium') {
    if (decoded !== null) {
      message = `variation sequence: review (${countLabel}) decodes to: "${decoded}"`;
    } else {
      const hexBytes = bucket.bytes
        .map((b) => `0x${b.toString(16).toUpperCase().padStart(2, '0')}`)
        .join(' ');
      message = `variation sequence: review (${countLabel}; bytes: ${hexBytes})`;
    }
  } else {
    message = decoded !== null
      ? `Variation selector payload (${countLabel}) decodes to: "${decoded}"`
      : `Variation selector payload (${countLabel})`;
  }

  return {
    rule: RULES.GG005.id,
    severity,
    file,
    line: bucket.firstLineIdx + 1,
    column: bucket.firstStartCol,
    message,
    evidence: formatEvidenceRaw(
      bucket.firstRawLine,
      bucket.firstLineStart,
      bucket.firstLineEnd,
      bucket.firstStartU,
      bucket.firstEndCol - bucket.firstStartCol
    )
  };
}

function scanTw005Line(rawLine, start, end, lineIdx, buckets) {
  const isStr = typeof rawLine === 'string';
  if (isStr) {
    let hasVs = false;
    for (let k = start; k < end; k++) {
      const code = rawLine.charCodeAt(k);
      if ((code >= 0xFE00 && code <= 0xFE0F) || code === 0xDB40) {
        hasVs = true;
        break;
      }
    }
    if (!hasVs) return;
  }
  let u = start;
  let cpIdx = 0;
  let currentHighChunk = null;

  while (u < end) {
    const cp = cpAtRaw(rawLine, isStr, u);
    const step = isStr && cp > 0xFFFF ? 2 : 1;
    const nextU = u + step;
    if (nextU < end) {
      const nextCp = cpAtRaw(rawLine, isStr, nextU);
      if (isIdeographicVariationSelector(nextCp) && RE_HAN.test(chAtRaw(rawLine, isStr, u))) {
        currentHighChunk = null;
        const regionStartCp = cpIdx;
        const firstVsU = nextU;
        const byteStart = buckets.hanBytes.length;
        while (u < end) {
          const curCp = cpAtRaw(rawLine, isStr, u);
          const curStep = isStr && curCp > 0xFFFF ? 2 : 1;
          const vsU = u + curStep;
          if (vsU >= end) break;
          const vsCp = cpAtRaw(rawLine, isStr, vsU);
          if (!isIdeographicVariationSelector(vsCp) || !RE_HAN.test(chAtRaw(rawLine, isStr, u))) break;
          buckets.hanBytes.push(variationSelectorByte(vsCp));
          u = vsU + (isStr && vsCp > 0xFFFF ? 2 : 1);
          cpIdx += 2;
        }
        buckets.hanRegions.push({
          lineIdx,
          rawLine,
          lineStart: start,
          lineEnd: end,
          startU: firstVsU,
          startCol: regionStartCp + 2,
          endCol: cpIdx,
          byteStart,
          byteEnd: buckets.hanBytes.length
        });
        continue;
      }
    }

    const tier = classifyVariationSelectorRaw(rawLine, isStr, start, u, cp);
    if (tier === null || tier === 'exempt' || tier === 'han-ivs') {
      currentHighChunk = null;
      u += step;
      cpIdx++;
      continue;
    }

    const byteVal = variationSelectorByte(cp);
    if (tier === 'medium') {
      currentHighChunk = null;
      const bucket = buckets.medium;
      if (bucket.firstLineIdx === -1) {
        bucket.firstLineIdx = lineIdx;
        bucket.firstRawLine = rawLine;
        bucket.firstLineStart = start;
        bucket.firstLineEnd = end;
        bucket.firstStartU = u;
        bucket.firstStartCol = cpIdx + 1;
        let endU = u + step;
        let endCpIdx = cpIdx;
        while (endU < end) {
          const ecp = cpAtRaw(rawLine, isStr, endU);
          if (classifyVariationSelectorRaw(rawLine, isStr, start, endU, ecp) !== tier) break;
          endU += isStr && ecp > 0xFFFF ? 2 : 1;
          endCpIdx++;
        }
        bucket.firstEndCol = endCpIdx + 1;
      }
      bucket.bytes.push(byteVal);
    } else {
      if (currentHighChunk === null) {
        let endU = u + step;
        let endCpIdx = cpIdx;
        while (endU < end) {
          const ecp = cpAtRaw(rawLine, isStr, endU);
          if (classifyVariationSelectorRaw(rawLine, isStr, start, endU, ecp) !== 'high') break;
          endU += isStr && ecp > 0xFFFF ? 2 : 1;
          endCpIdx++;
        }
        currentHighChunk = {
          lineIdx,
          rawLine,
          lineStart: start,
          lineEnd: end,
          startU: u,
          startCol: cpIdx + 1,
          endCol: endCpIdx + 1,
          bytes: []
        };
        buckets.nonHanHighChunks.push(currentHighChunk);
      }
      currentHighChunk.bytes.push(byteVal);
    }
    u += step;
    cpIdx++;
  }
}

export function detectGg005(linesCps, file) {
  const buckets = createTw005Buckets();

  for (let lineIdx = 0; lineIdx < linesCps.length; lineIdx++) {
    const line = linesCps[lineIdx];
    scanTw005Line(line, 0, line.length, lineIdx, buckets);
  }

  const finalized = finalizeTw005Buckets(buckets);
  const findings = [];
  const highFinding = buildTw005Finding(finalized.high, 'high', file);
  if (highFinding) findings.push(highFinding);
  const mediumFinding = buildTw005Finding(finalized.medium, 'medium', file);
  if (mediumFinding) findings.push(mediumFinding);
  return findings;
}

const GREEK_SYMBOL_EXEMPT = new Set([
  0x03B1, // α
  0x03B2, // β
  0x03B3, // γ
  0x03B4, // δ
  0x0394, // Δ
  0x03B5, // ε
  0x03B8, // θ
  0x03BB, // λ
  0x03BC, // μ
  0x03C0, // π
  0x03C3, // σ
  0x03A3, // Σ
  0x03C4, // τ
  0x03C6, // φ
  0x03C9, // ω
  0x03A9, // Ω
  0x2126  // Ω OHM SIGN
]);

const CYRILLIC_GREEK_NAMES = (() => {
  const map = new Map();
  const baseCyr = [
    'A', 'BE', 'VE', 'GHE', 'DE', 'IE', 'ZHE', 'ZE', 'I', 'SHORT I',
    'KA', 'EL', 'EM', 'EN', 'O', 'PE', 'ER', 'ES', 'TE', 'U',
    'EF', 'HA', 'TSE', 'CHE', 'SHA', 'SHCHA', 'HARD SIGN', 'YERU', 'SOFT SIGN', 'E', 'YU', 'YA'
  ];
  for (let i = 0; i < baseCyr.length; i++) {
    map.set(0x0410 + i, `CYRILLIC CAPITAL LETTER ${baseCyr[i]}`);
    map.set(0x0430 + i, `CYRILLIC SMALL LETTER ${baseCyr[i]}`);
  }
  const extCyr = [
    'IE WITH GRAVE', 'IO', 'DJE', 'GJE', 'UKRAINIAN IE', 'DZE', 'BYELORUSSIAN-UKRAINIAN I', 'YI',
    'JE', 'LJE', 'NJE', 'TSHE', 'KJE', 'I WITH GRAVE', 'SHORT U', 'DZHE'
  ];
  for (let i = 0; i < extCyr.length; i++) {
    map.set(0x0400 + i, `CYRILLIC CAPITAL LETTER ${extCyr[i]}`);
    map.set(0x0450 + i, `CYRILLIC SMALL LETTER ${extCyr[i]}`);
  }
  map.set(0x0490, 'CYRILLIC CAPITAL LETTER GHE WITH UPTURN');
  map.set(0x0491, 'CYRILLIC SMALL LETTER GHE WITH UPTURN');

  const greekBase = [
    'ALPHA', 'BETA', 'GAMMA', 'DELTA', 'EPSILON', 'ZETA', 'ETA', 'THETA',
    'IOTA', 'KAPPA', 'LAMDA', 'MU', 'NU', 'XI', 'OMICRON', 'PI',
    'RHO', null, 'SIGMA', 'TAU', 'UPSILON', 'PHI', 'CHI', 'PSI', 'OMEGA'
  ];
  for (let i = 0; i < greekBase.length; i++) {
    if (greekBase[i] === null) {
      map.set(0x03C2, 'GREEK SMALL LETTER FINAL SIGMA');
      continue;
    }
    map.set(0x0391 + i, `GREEK CAPITAL LETTER ${greekBase[i]}`);
    map.set(0x03B1 + i, `GREEK SMALL LETTER ${greekBase[i]}`);
  }
  const greekExtra = [
    [0x0386, 'GREEK CAPITAL LETTER ALPHA WITH TONOS'],
    [0x0388, 'GREEK CAPITAL LETTER EPSILON WITH TONOS'],
    [0x0389, 'GREEK CAPITAL LETTER ETA WITH TONOS'],
    [0x038A, 'GREEK CAPITAL LETTER IOTA WITH TONOS'],
    [0x038C, 'GREEK CAPITAL LETTER OMICRON WITH TONOS'],
    [0x038E, 'GREEK CAPITAL LETTER UPSILON WITH TONOS'],
    [0x038F, 'GREEK CAPITAL LETTER OMEGA WITH TONOS'],
    [0x0390, 'GREEK SMALL LETTER IOTA WITH DIALYTIKA AND TONOS'],
    [0x03AA, 'GREEK CAPITAL LETTER IOTA WITH DIALYTIKA'],
    [0x03AB, 'GREEK CAPITAL LETTER UPSILON WITH DIALYTIKA'],
    [0x03AC, 'GREEK SMALL LETTER ALPHA WITH TONOS'],
    [0x03AD, 'GREEK SMALL LETTER EPSILON WITH TONOS'],
    [0x03AE, 'GREEK SMALL LETTER ETA WITH TONOS'],
    [0x03AF, 'GREEK SMALL LETTER IOTA WITH TONOS'],
    [0x03B0, 'GREEK SMALL LETTER UPSILON WITH DIALYTIKA AND TONOS'],
    [0x03CA, 'GREEK SMALL LETTER IOTA WITH DIALYTIKA'],
    [0x03CB, 'GREEK SMALL LETTER UPSILON WITH DIALYTIKA'],
    [0x03CC, 'GREEK SMALL LETTER OMICRON WITH TONOS'],
    [0x03CD, 'GREEK SMALL LETTER UPSILON WITH TONOS'],
    [0x03CE, 'GREEK SMALL LETTER OMEGA WITH TONOS'],
    [0x03F2, 'GREEK LUNATE SIGMA SYMBOL'],
    [0x03F9, 'GREEK CAPITAL LUNATE SIGMA SYMBOL'],
    [0x2126, 'OHM SIGN']
  ];
  for (const [cp, name] of greekExtra) {
    map.set(cp, name);
  }
  return map;
})();

function isAsciiLetter(cp) {
  return (cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A);
}

function isAsciiDigit(cp) {
  return cp >= 0x30 && cp <= 0x39;
}

function isSchemeChar(cp) {
  return isAsciiLetter(cp) || isAsciiDigit(cp) || cp === 0x2B || cp === 0x2D || cp === 0x2E;
}

function isWordCp(ch, cp) {
  if (cp <= 0x7F) return isAsciiLetter(cp) || isAsciiDigit(cp);
  return RE_WORD_CP.test(ch);
}

function classifyLetterScript(ch, cp) {
  if (cp <= 0x7F) return isAsciiLetter(cp) ? 'latin' : null;
  if (RE_LATIN_LETTER.test(ch)) return 'latin';
  if (cp >= 0x0370) {
    if (RE_CYRILLIC_LETTER.test(ch)) return 'cyrillic';
    if (RE_GREEK_LETTER.test(ch)) return 'greek';
  }
  return null;
}

function isUrlWhitespaceOrStop(ch, cp) {
  if (cp <= 0x20 || cp === 0x7F || ch === '\u00A0') return true;
  if (/\s/u.test(ch)) return true;
  return (
    ch === '<' || ch === '>' || ch === '"' || ch === "'" || ch === '`' ||
    ch === '(' || ch === ')' || ch === '[' || ch === ']' || ch === '{' || ch === '}' ||
    ch === ',' || ch === ';' || ch === '|' || ch === '\\'
  );
}

function isAuthorityStop(ch, cp) {
  return ch === '/' || ch === '?' || ch === '#' || isUrlWhitespaceOrStop(ch, cp);
}

function isDomainLikeLabels(labels) {
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!RE_HOST_LABEL.test(label)) return false;
  }
  let nonTldHasLetter = false;
  for (let i = 0; i < labels.length - 1; i++) {
    for (const ch of labels[i]) {
      if (RE_LETTER.test(ch)) {
        nonTldHasLetter = true;
        break;
      }
    }
    if (nonTldHasLetter) break;
  }
  if (!nonTldHasLetter) return false;

  const tld = labels[labels.length - 1];
  if (RE_ASCII_TLD.test(tld)) return true;

  const tldCps = Array.from(tld);
  if (tldCps.length < 2 || tldCps.length > 24) return false;
  let latin = 0;
  let cyrillic = 0;
  let greek = 0;
  let suspiciousNonLatin = 0;
  for (const ch of tldCps) {
    const cp = ch.codePointAt(0);
    if (!RE_LETTER.test(ch)) return false;
    const script = classifyLetterScript(ch, cp);
    if (script === 'latin') latin++;
    else if (script === 'cyrillic') {
      cyrillic++;
      suspiciousNonLatin++;
    } else if (script === 'greek') {
      greek++;
      if (!GREEK_SYMBOL_EXEMPT.has(cp)) suspiciousNonLatin++;
    } else {
      return false;
    }
  }
  if (latin > 0 && suspiciousNonLatin > 0) return true;
  return latin === 0 && (cyrillic === tldCps.length || greek === tldCps.length);
}

function markDomainAndUrlHosts(lineCps) {
  const len = lineCps.length;
  const inHost = new Uint8Array(len);
  const inUrlNonHost = new Uint8Array(len);
  const urlInfos = [];

  let i = 0;
  while (i + 2 < len) {
    if (lineCps[i] === ':' && lineCps[i + 1] === '/' && lineCps[i + 2] === '/') {
      let s = i - 1;
      while (s >= 0 && isSchemeChar(lineCps[s].codePointAt(0))) {
        s--;
      }
      const schemeStart = s + 1;
      if (schemeStart < i && isAsciiLetter(lineCps[schemeStart].codePointAt(0))) {
        const authStart = i + 3;
        let authEnd = authStart;
        while (authEnd < len && !isAuthorityStop(lineCps[authEnd], lineCps[authEnd].codePointAt(0))) {
          authEnd++;
        }
        let hostLimit = authEnd;
        while (hostLimit > authStart && lineCps[hostLimit - 1] === '.') {
          hostLimit--;
        }
        let hostStart = authStart;
        for (let k = hostStart; k < hostLimit; k++) {
          if (lineCps[k] === '@') hostStart = k + 1;
        }
        let hostEnd = hostLimit;
        for (let k = hostLimit - 1; k >= hostStart; k--) {
          if (lineCps[k] === ':') {
            hostEnd = k;
            break;
          }
          if (!isAsciiDigit(lineCps[k].codePointAt(0))) break;
        }
        for (let k = hostStart; k < hostEnd; k++) {
          inHost[k] = 1;
        }
        let urlEnd = authEnd;
        while (urlEnd < len) {
          const ch = lineCps[urlEnd];
          const cp = ch.codePointAt(0);
          if (cp <= 0x20 || cp === 0x7F || /\s/u.test(ch)) break;
          if (ch === '<' || ch === '>' || ch === '"' || ch === "'" || ch === '`' || ch === ')' || ch === ']' || ch === '}') {
            break;
          }
          urlEnd++;
        }
        for (let k = hostEnd; k < urlEnd; k++) {
          inUrlNonHost[k] = 1;
        }
        if (hostStart < hostEnd) {
          urlInfos.push({ schemeStart, hostStart, hostEnd, urlEnd });
        }
        i = urlEnd;
        continue;
      }
    }
    i++;
  }

  let afterSlashInToken = false;
  i = 0;
  while (i < len) {
    const ch = lineCps[i];
    const cp = ch.codePointAt(0);
    if (inHost[i] || inUrlNonHost[i]) {
      afterSlashInToken = false;
      i++;
      continue;
    }
    if (ch === '/') {
      afterSlashInToken = true;
      i++;
      continue;
    }
    if (isUrlWhitespaceOrStop(ch, cp)) {
      afterSlashInToken = false;
      i++;
      continue;
    }
    if (isWordCp(ch, cp) || ch === '.' || ch === '-') {
      const runStart = i;
      while (i < len && !inHost[i] && !inUrlNonHost[i]) {
        const c = lineCps[i];
        const cCp = c.codePointAt(0);
        if (!(isWordCp(c, cCp) || c === '.' || c === '-')) break;
        i++;
      }
      if (!afterSlashInToken) {
        let domStart = runStart;
        let domEnd = i;
        while (domStart < domEnd && (lineCps[domStart] === '.' || lineCps[domStart] === '-')) {
          domStart++;
        }
        while (domEnd > domStart && (lineCps[domEnd - 1] === '.' || lineCps[domEnd - 1] === '-')) {
          domEnd--;
        }
        if (domEnd - domStart >= 3) {
          const sliceStr = lineCps.slice(domStart, domEnd).join('');
          if (sliceStr.includes('.')) {
            const labels = sliceStr.split('.');
            if (isDomainLikeLabels(labels)) {
              for (let k = domStart; k < domEnd; k++) {
                inHost[k] = 1;
              }
            }
          }
        }
      }
      continue;
    }
    i++;
  }

  return { inHost, urlInfos };
}

function formatLookalikeLetter(ch, cp, script) {
  const known = CYRILLIC_GREEK_NAMES.get(cp);
  if (known) {
    return `${ch} (U+${formatHex(cp)} ${known})`;
  }
  const fallback = script === 'cyrillic' ? 'CYRILLIC LETTER' : 'GREEK LETTER';
  return `${ch} (U+${formatHex(cp)} ${fallback})`;
}

function decodePercentHost(rawHost) {
  try {
    return decodeURIComponent(rawHost);
  } catch {
    return rawHost.replace(/(?:%[0-9A-Fa-f]{2})+/g, (m) => {
      try {
        return decodeURIComponent(m);
      } catch {
        return m;
      }
    });
  }
}

function analyzeMixedWordCps(wordCps, startIdx, endIdx, isInHost) {
  let latinCount = 0;
  const cyrillicLetters = [];
  const greekLetters = [];

  for (let k = startIdx; k < endIdx; k++) {
    const ch = wordCps[k];
    const cp = ch.codePointAt(0);
    const script = classifyLetterScript(ch, cp);
    if (script === 'latin') {
      latinCount++;
    } else if (script === 'cyrillic') {
      cyrillicLetters.push({ ch, cp, script });
    } else if (script === 'greek') {
      greekLetters.push({ ch, cp, script });
    }
  }

  if (latinCount === 0 || (cyrillicLetters.length === 0 && greekLetters.length === 0)) {
    return null;
  }

  const isExemptGreekSymbol =
    !isInHost &&
    cyrillicLetters.length === 0 &&
    greekLetters.length === 1 &&
    GREEK_SYMBOL_EXEMPT.has(greekLetters[0].cp);

  if (isExemptGreekSymbol) return null;

  const seenCps = new Set();
  const nonLatinFormatted = [];
  for (let k = startIdx; k < endIdx; k++) {
    const ch = wordCps[k];
    const cp = ch.codePointAt(0);
    const script = classifyLetterScript(ch, cp);
    if (script === 'cyrillic' || script === 'greek') {
      if (!seenCps.has(cp)) {
        seenCps.add(cp);
        nonLatinFormatted.push(formatLookalikeLetter(ch, cp, script));
      }
    }
  }

  let scriptLabel;
  if (cyrillicLetters.length > 0 && greekLetters.length > 0) {
    scriptLabel = 'Cyrillic and Greek';
  } else if (cyrillicLetters.length > 0) {
    scriptLabel = 'Cyrillic';
  } else {
    scriptLabel = 'Greek';
  }

  const letterNoun = nonLatinFormatted.length === 1 ? 'letter' : 'letters';
  return {
    severity: isInHost ? 'high' : 'medium',
    message: `Latin word contains ${scriptLabel} ${letterNoun}: ${nonLatinFormatted.join(', ')}`
  };
}

function scanDecodedHostStr(hostStr, isInHost) {
  if (!hostStr || !RE_HAS_CYRILLIC_OR_GREEK.test(hostStr)) return [];
  const cps = Array.from(hostStr);
  const results = [];
  let i = 0;
  while (i < cps.length) {
    if (!isWordCp(cps[i], cps[i].codePointAt(0))) {
      i++;
      continue;
    }
    const wordStart = i;
    while (i < cps.length && isWordCp(cps[i], cps[i].codePointAt(0))) {
      i++;
    }
    const analyzed = analyzeMixedWordCps(cps, wordStart, i, isInHost);
    if (analyzed) results.push(analyzed);
  }
  return results;
}

function isUrlAuthorityStopCode(code) {
  if (code <= 0x20 || code === 0x7F || code === 0xA0) return true;
  if (code > 0x7F) return /\s/u.test(String.fromCharCode(code));
  return (
    code === 0x2F || code === 0x3F || code === 0x23 ||
    code === 0x3C || code === 0x3E || code === 0x22 || code === 0x27 || code === 0x60 ||
    code === 0x28 || code === 0x29 || code === 0x5B || code === 0x5D || code === 0x7B || code === 0x7D ||
    code === 0x2C || code === 0x3B || code === 0x7C || code === 0x5C
  );
}

function hasUrlPercentHost(str) {
  let pos = 0;
  const len = str.length;
  while (pos < len) {
    const idx = str.indexOf('://', pos);
    if (idx === -1) return false;
    let i = idx + 3;
    while (i < len) {
      const code = str.charCodeAt(i);
      if (code === 0x25) return true; // '%'
      if (isUrlAuthorityStopCode(code)) break;
      i++;
    }
    pos = i + 1;
  }
  return false;
}

function scanTw007Line(rawLine, lineIdx, file, findings) {
  const isStr = typeof rawLine === 'string';
  const hasEncodedUrl = isStr
    ? hasUrlPercentHost(rawLine)
    : (rawLine.includes('%') && rawLine.includes(':'));
  if (isStr && !RE_HAS_CYRILLIC_OR_GREEK.test(rawLine) && !hasEncodedUrl) return;
  const lineCps = toLineCps(rawLine);
  let hasPotentialLookalike = false;
  for (let k = 0; k < lineCps.length; k++) {
    const ch = lineCps[k];
    const cp = ch.codePointAt(0);
    if (cp >= 0x0370 && (RE_CYRILLIC_LETTER.test(ch) || RE_GREEK_LETTER.test(ch))) {
      hasPotentialLookalike = true;
      break;
    }
  }
  if (!hasPotentialLookalike && !hasEncodedUrl) return;

  const { inHost, urlInfos } = markDomainAndUrlHosts(lineCps);
  const lineNum = lineIdx + 1;
  const cap = createLineRuleCap(RULES.GG007.id, file, findings);
  let skipEncodedHost = null;

  if (hasEncodedUrl && urlInfos.length > 0) {
    for (const uInfo of urlInfos) {
      const rawHost = lineCps.slice(uInfo.hostStart, uInfo.hostEnd).join('');
      if (!rawHost.includes('%')) continue;
      if (!skipEncodedHost) skipEncodedHost = new Uint8Array(lineCps.length);
      for (let k = uInfo.hostStart; k < uInfo.hostEnd; k++) {
        skipEncodedHost[k] = 1;
      }

      const seenMsgs = new Set();
      let labelOffset = 0;
      for (const rawLabel of rawHost.split('.')) {
        if (rawLabel.includes('%') || RE_HAS_CYRILLIC_OR_GREEK.test(rawLabel)) {
          const decodedLabel = decodePercentHost(rawLabel);
          const hits = scanDecodedHostStr(decodedLabel, true);
          for (const hit of hits) {
            const startCol = uInfo.hostStart + labelOffset + 1;
            const endCol = uInfo.hostStart + labelOffset + rawLabel.length;
            seenMsgs.add(hit.message);
            cap.add(
              lineNum,
              startCol,
              hit.severity,
              () => ({
                rule: RULES.GG007.id,
                severity: hit.severity,
                file,
                line: lineNum,
                column: startCol,
                message: hit.message,
                evidence: formatEvidence(lineCps, startCol, endCol)
              }),
              () => formatEvidence(lineCps, startCol, endCol)
            );
          }
        }
        labelOffset += rawLabel.length + 1;
      }

      const rawUrl = lineCps.slice(uInfo.schemeStart, uInfo.urlEnd).join('');
      try {
        const parsed = new URL(rawUrl);
        if (parsed.hostname) {
          let parsedHost = decodePercentHost(parsed.hostname);
          if (parsedHost.includes('xn--')) {
            parsedHost = domainToUnicode(parsedHost);
          }
          for (const hit of scanDecodedHostStr(parsedHost, true)) {
            if (seenMsgs.has(hit.message)) continue;
            seenMsgs.add(hit.message);
            const startCol = uInfo.hostStart + 1;
            const endCol = uInfo.hostEnd;
            cap.add(
              lineNum,
              startCol,
              hit.severity,
              () => ({
                rule: RULES.GG007.id,
                severity: hit.severity,
                file,
                line: lineNum,
                column: startCol,
                message: hit.message,
                evidence: formatEvidence(lineCps, startCol, endCol)
              }),
              () => formatEvidence(lineCps, startCol, endCol)
            );
          }
        }
      } catch {
        // Invalid URL syntax; rawHost percent-decoding already checked above
      }
    }
  }

  let i = 0;
  while (i < lineCps.length) {
    if ((skipEncodedHost && skipEncodedHost[i]) || !isWordCp(lineCps[i], lineCps[i].codePointAt(0))) {
      i++;
      continue;
    }
    const wordStart = i;
    let isInHost = false;

    while (i < lineCps.length && !(skipEncodedHost && skipEncodedHost[i]) && isWordCp(lineCps[i], lineCps[i].codePointAt(0))) {
      if (inHost[i]) isInHost = true;
      i++;
    }

    const analyzed = analyzeMixedWordCps(lineCps, wordStart, i, isInHost);
    if (!analyzed) continue;

    const startCol = wordStart + 1;
    const endCol = i;
    cap.add(
      lineNum,
      startCol,
      analyzed.severity,
      () => ({
        rule: RULES.GG007.id,
        severity: analyzed.severity,
        file,
        line: lineNum,
        column: startCol,
        message: analyzed.message,
        evidence: formatEvidence(lineCps, startCol, endCol)
      }),
      () => formatEvidence(lineCps, startCol, endCol)
    );
  }
  cap.flush();
}

export function detectGg007(linesCps, file) {
  const findings = [];
  for (let lineIdx = 0; lineIdx < linesCps.length; lineIdx++) {
    scanTw007Line(linesCps[lineIdx], lineIdx, file, findings);
  }
  return findings;
}

function forEachLineRange(text, fn) {
  let lineStart = 0;
  let lineIdx = 0;
  const len = text.length;
  for (let i = 0; i < len; i++) {
    const code = text.charCodeAt(i);
    if (code === 0x0D || code === 0x0A || code === 0x2028 || code === 0x2029) {
      fn(lineStart, i, lineIdx++);
      if (code === 0x0D && i + 1 < len && text.charCodeAt(i + 1) === 0x0A) {
        i++;
      }
      lineStart = i + 1;
    }
  }
  fn(lineStart, len, lineIdx);
}

export function detectLineRules(text, file) {
  const findings = [];
  const tw005Buckets = createTw005Buckets();
  const invisibleScanner = createInvisibleAndJoinersScanner(file, text);
  const hasTw001 = text.includes('\uDB40');
  const hasTw002 = RE_HAS_BIDI.test(text);
  const hasTw005 = RE_HAS_VS.test(text);
  const hasTw007 = RE_HAS_CYRILLIC_OR_GREEK.test(text) || hasUrlPercentHost(text);

  forEachLineRange(text, (start, end, lineIdx) => {
    invisibleScanner.feedLine(text, start, end, lineIdx);
    if (hasTw001) {
      scanTw001Line(text, start, end, lineIdx, file, findings);
    }
    if (hasTw005) {
      scanTw005Line(text, start, end, lineIdx, tw005Buckets);
    }
    if (hasTw002 || hasTw007) {
      const line = text.slice(start, end);
      if (hasTw002) scanTw002Line(line, lineIdx, file, findings);
      if (hasTw007) scanTw007Line(line, lineIdx, file, findings);
    }
  });

  const invisible = invisibleScanner.finish();
  for (const f of invisible.findings) findings.push(f);
  const finalizedTw005 = finalizeTw005Buckets(tw005Buckets);
  const highTw005 = buildTw005Finding(finalizedTw005.high, 'high', file);
  if (highTw005) findings.push(highTw005);
  const mediumTw005 = buildTw005Finding(finalizedTw005.medium, 'medium', file);
  if (mediumTw005) findings.push(mediumTw005);

  return {
    findings,
    joinersExempted: invisible.joinersExempted,
    invisibleExempted: invisible.invisibleExempted
  };
}

function buildLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code === 0x0D) {
      if (i + 1 < text.length && text.charCodeAt(i + 1) === 0x0A) {
        i++;
      }
      starts.push(i + 1);
    } else if (code === 0x0A || code === 0x2028 || code === 0x2029) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function countCodePointsRange(text, start, end) {
  let count = 0;
  for (let i = start; i < end; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xD800 && code <= 0xDBFF && i + 1 < end) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xDC00 && next <= 0xDFFF) {
        i++;
      }
    }
    count++;
  }
  return count;
}

function firstLineCodePointLength(text, start, end) {
  let limit = start;
  while (limit < end) {
    const code = text.charCodeAt(limit);
    if (code === 0x0D || code === 0x0A || code === 0x2028 || code === 0x2029) {
      break;
    }
    limit++;
  }
  return countCodePointsRange(text, start, limit);
}

function createLineColTracker(text, getLineStarts) {
  let lineStarts = null;
  let lineIdx = 0;
  let lastOffset = 0;
  let lastCol = 1;

  return function positionAt(utf16Offset) {
    if (lineStarts === null) {
      lineStarts = typeof getLineStarts === 'function' ? getLineStarts() : getLineStarts;
      lastOffset = lineStarts[0];
    }
    if (utf16Offset < lastOffset) {
      let lo = 0;
      let hi = lineStarts.length - 1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (lineStarts[mid] <= utf16Offset) {
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }
      lineIdx = hi;
      lastOffset = lineStarts[lineIdx];
      lastCol = 1;
    } else {
      while (lineIdx + 1 < lineStarts.length && lineStarts[lineIdx + 1] <= utf16Offset) {
        lineIdx++;
      }
      if (lastOffset < lineStarts[lineIdx]) {
        lastOffset = lineStarts[lineIdx];
        lastCol = 1;
      }
    }

    lastCol += countCodePointsRange(text, lastOffset, utf16Offset);
    lastOffset = utf16Offset;
    return { lineIdx, line: lineIdx + 1, column: lastCol };
  };
}

function findInstructionMatches(snippet) {
  const matches = [];
  for (const { label, regex } of INSTRUCTION_PATTERNS) {
    regex.lastIndex = 0;
    let m;
    while ((m = regex.exec(snippet)) !== null) {
      matches.push({
        index: m.index,
        length: m[0].length,
        text: m[0],
        label
      });
      if (m[0].length === 0) regex.lastIndex++;
    }
  }
  matches.sort((a, b) => a.index - b.index || b.length - a.length);
  const deduped = [];
  let lastEnd = -1;
  for (const m of matches) {
    if (m.index >= lastEnd) {
      deduped.push(m);
      lastEnd = m.index + m.length;
    }
  }
  return deduped;
}

const RE_MARKDOWN_FILE = /\.(?:md|markdown|mdx|mdc|mkd|mdown|mkdn)$/i;

function isMarkdownFile(file) {
  if (!file || file === '<input>') return false;
  return RE_MARKDOWN_FILE.test(String(file));
}

function findMarkdownFencedCodeBlocks(text) {
  if (!text.includes('```') && !text.includes('~~~')) return null;
  const blocks = [];
  let inFence = false;
  let fenceChar = 0;
  let fenceLen = 0;
  let contentStart = -1;

  forEachLineRange(text, (start, end) => {
    let p = start;
    let spaces = 0;
    while (p < end && spaces < 3 && text.charCodeAt(p) === 0x20) {
      spaces++;
      p++;
    }
    if (!inFence) {
      if (p + 2 < end) {
        const chCode = text.charCodeAt(p);
        if (chCode === 0x60 || chCode === 0x7E) {
          let run = 0;
          while (p + run < end && text.charCodeAt(p + run) === chCode) {
            run++;
          }
          if (run >= 3) {
            let valid = true;
            if (chCode === 0x60) {
              for (let k = p + run; k < end; k++) {
                if (text.charCodeAt(k) === 0x60) {
                  valid = false;
                  break;
                }
              }
            }
            if (valid) {
              inFence = true;
              fenceChar = chCode;
              fenceLen = run;
              contentStart = -1;
            }
          }
        }
      }
    } else {
      if (contentStart === -1) {
        contentStart = start;
      }
      if (p < end && text.charCodeAt(p) === fenceChar) {
        let run = 0;
        while (p + run < end && text.charCodeAt(p + run) === fenceChar) {
          run++;
        }
        if (run >= fenceLen) {
          let onlyWs = true;
          for (let k = p + run; k < end; k++) {
            const c = text.charCodeAt(k);
            if (c !== 0x20 && c !== 0x09) {
              onlyWs = false;
              break;
            }
          }
          if (onlyWs) {
            blocks.push({ contentStart, contentEnd: start });
            inFence = false;
            fenceChar = 0;
            fenceLen = 0;
            contentStart = -1;
          }
        }
      }
    }
  });

  if (inFence && contentStart !== -1) {
    blocks.push({ contentStart, contentEnd: text.length });
  }
  return blocks.length > 0 ? blocks : null;
}

function getLineBounds(getLineStarts, text, lineIdx) {
  const lineStarts = getLineStarts();
  const start = lineStarts[lineIdx];
  let end;
  if (lineIdx + 1 < lineStarts.length) {
    end = lineStarts[lineIdx + 1] - 1;
    if (end > start && text.charCodeAt(end) === 0x0A && text.charCodeAt(end - 1) === 0x0D) {
      end--;
    }
  } else {
    end = text.length;
  }
  return { start, end };
}

function formatLineMatchEvidence(text, linesCps, getLineStarts, lineIdx, col, matchStartU, matchCpLen) {
  if (linesCps) {
    return formatEvidence(linesCps[lineIdx], col, col + matchCpLen - 1);
  }
  const { start, end } = getLineBounds(getLineStarts, text, lineIdx);
  return formatEvidenceRaw(text, start, end, matchStartU, matchCpLen - 1);
}

export function detectGg010AndTw011(text, linesCps, file, options = {}) {
  const agentFile = options.agentFile ?? isAgentInstructionFile(file);
  const findings = [];
  let lineStarts = null;
  const getLineStarts = () => lineStarts || (lineStarts = buildLineStarts(text));
  const commentPositionAt = createLineColTracker(text, getLineStarts);
  const plainPositionAt = createLineColTracker(text, getLineStarts);
  const fencedBlocks = isMarkdownFile(file) ? findMarkdownFencedCodeBlocks(text) : null;
  const tw010Cap = createLineRuleCap(RULES.GG010.id, file, findings);
  const tw011Cap = createLineRuleCap(RULES.GG011.id, file, findings);
  const plainSegments = [];
  let blockIdx = 0;
  let cursor = 0;
  let searchFrom = 0;
  let fenceContent = null;

  while (searchFrom < text.length) {
    const openIdx = text.indexOf('<!--', searchFrom);
    if (openIdx === -1) break;
    while (fencedBlocks && blockIdx < fencedBlocks.length && fencedBlocks[blockIdx].contentEnd <= openIdx) {
      blockIdx++;
      fenceContent = null;
    }
    const activeBlock =
      fencedBlocks &&
      blockIdx < fencedBlocks.length &&
      openIdx >= fencedBlocks[blockIdx].contentStart &&
      openIdx < fencedBlocks[blockIdx].contentEnd
        ? fencedBlocks[blockIdx]
        : null;

    let closeIdx;
    if (activeBlock !== null) {
      const { contentStart, contentEnd } = activeBlock;
      fenceContent ??= text.slice(contentStart, contentEnd);
      const closeOffset = fenceContent.indexOf('-->', openIdx + 4 - contentStart);
      if (closeOffset === -1) {
        searchFrom = contentEnd;
        continue;
      }
      closeIdx = contentStart + closeOffset;
    } else {
      closeIdx = text.indexOf('-->', openIdx + 4);
      if (closeIdx === -1) break;
    }

    if (openIdx > cursor) {
      plainSegments.push({ offset: cursor, text: text.slice(cursor, openIdx) });
    }
    const commentEnd = closeIdx + 3;
    cursor = commentEnd;
    searchFrom = commentEnd;

    const effectiveAgentComment = agentFile && activeBlock === null;
    const inner = text.slice(openIdx + 4, closeIdx);
    const matches = findInstructionMatches(inner);
    if (matches.length > 0) {
      const pos = commentPositionAt(openIdx);
      const commentCpLen = firstLineCodePointLength(text, openIdx, commentEnd);
      const sev = effectiveAgentComment ? 'high' : 'low';
      tw010Cap.add(
        pos.line,
        pos.column,
        sev,
        () => {
          const phrase = sanitizeMessageText(matches[0].text.replace(/[ \t\r\n]+/g, ' '));
          return {
            rule: RULES.GG010.id,
            severity: sev,
            file,
            line: pos.line,
            column: pos.column,
            message: `Instruction-like phrase in HTML comment: "${phrase}"`,
            evidence: formatLineMatchEvidence(text, linesCps, getLineStarts, pos.lineIdx, pos.column, openIdx, commentCpLen)
          };
        },
        () => formatLineMatchEvidence(text, linesCps, getLineStarts, pos.lineIdx, pos.column, openIdx, commentCpLen)
      );
    } else if (effectiveAgentComment && countCodePointsRange(text, openIdx + 4, closeIdx) > 200) {
      const pos = commentPositionAt(openIdx);
      const commentCpLen = firstLineCodePointLength(text, openIdx, commentEnd);
      tw010Cap.add(
        pos.line,
        pos.column,
        'medium',
        () => ({
          rule: RULES.GG010.id,
          severity: 'medium',
          file,
          line: pos.line,
          column: pos.column,
          message: 'long hidden comment in agent instruction file',
          evidence: formatLineMatchEvidence(text, linesCps, getLineStarts, pos.lineIdx, pos.column, openIdx, commentCpLen)
        }),
        () => formatLineMatchEvidence(text, linesCps, getLineStarts, pos.lineIdx, pos.column, openIdx, commentCpLen)
      );
    }
  }
  tw010Cap.flush();

  if (cursor < text.length) {
    plainSegments.push({ offset: cursor, text: text.slice(cursor) });
  }

  for (const seg of plainSegments) {
    const plainMatches = findInstructionMatches(seg.text);
    for (const m of plainMatches) {
      const matchStart = seg.offset + m.index;
      const pos = plainPositionAt(matchStart);
      const matchCpLen = firstLineCodePointLength(text, matchStart, matchStart + m.length);
      tw011Cap.add(
        pos.line,
        pos.column,
        'low',
        () => {
          const phrase = sanitizeMessageText(m.text.replace(/[ \t\r\n]+/g, ' '));
          return {
            rule: RULES.GG011.id,
            severity: 'low',
            file,
            line: pos.line,
            column: pos.column,
            message: `Instruction-like phrase in text: "${phrase}"`,
            evidence: formatLineMatchEvidence(text, linesCps, getLineStarts, pos.lineIdx, pos.column, matchStart, matchCpLen)
          };
        },
        () => formatLineMatchEvidence(text, linesCps, getLineStarts, pos.lineIdx, pos.column, matchStart, matchCpLen)
      );
    }
  }
  tw011Cap.flush();

  return findings;
}

function extractQueryBeforeFragment(rawUrl) {
  const hashIdx = rawUrl.indexOf('#');
  const end = hashIdx === -1 ? rawUrl.length : hashIdx;
  const qIdx = rawUrl.indexOf('?');
  if (qIdx === -1 || qIdx >= end) return '';
  return rawUrl.slice(qIdx + 1, end);
}

function isSimpleHttpHostRange(text, hostStart, urlEnd) {
  let i = hostStart;
  let labelLen = 0;
  let lastLabelStart = hostStart;
  let lastLabelOnlyAlpha = true;
  let dotCount = 0;

  while (i < urlEnd) {
    const c = text.charCodeAt(i);
    if (c === 0x2F || c === 0x3F || c === 0x23 || c === 0x3A) { // '/', '?', '#', ':'
      break;
    }
    if (c === 0x2E) { // '.'
      if (labelLen === 0) return -1;
      dotCount++;
      labelLen = 0;
      lastLabelStart = i + 1;
      lastLabelOnlyAlpha = true;
      i++;
      continue;
    }
    const isAlpha = (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A);
    const isDigitOrHyphen = (c >= 0x30 && c <= 0x39) || c === 0x2D;
    if (!isAlpha && !isDigitOrHyphen) return -1;
    if (!isAlpha) lastLabelOnlyAlpha = false;
    labelLen++;
    i++;
  }

  const lastLabelLen = i - lastLabelStart;
  if (dotCount === 0 || !lastLabelOnlyAlpha || lastLabelLen < 2 || lastLabelLen > 24) {
    return -1;
  }

  if (i < urlEnd && text.charCodeAt(i) === 0x3A) { // ':'
    i++;
    let portDigits = 0;
    while (i < urlEnd) {
      const c = text.charCodeAt(i);
      if (c === 0x2F || c === 0x3F || c === 0x23) break;
      if (c < 0x30 || c > 0x39) return -1;
      portDigits++;
      i++;
    }
    if (portDigits === 0) return -1;
  }

  return i;
}

function checkImageQueryRange(text, qStart, qEnd) {
  let pStart = qStart;
  let eqIdx = -1;
  for (let i = qStart; i < qEnd; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x7B || c === 0x7D) { // '{' or '}'
      return 'template-like query parameter';
    }
    if (c === 0x24 && i + 1 < qEnd && text.charCodeAt(i + 1) === 0x7B) { // '${'
      return 'template-like query parameter';
    }
    if (
      c === 0x25 &&
      i + 2 < qEnd &&
      text.charCodeAt(i + 1) === 0x37 &&
      (text.charCodeAt(i + 2) | 0x20) === 0x62 // '%7b'
    ) {
      return 'template-like query parameter';
    }
    if (c === 0x3D && eqIdx === -1) { // '='
      eqIdx = i;
    } else if (c === 0x26) { // '&'
      if (eqIdx !== -1 && i - (eqIdx + 1) > 100) {
        return `query value exceeds 100 characters (${i - (eqIdx + 1)} chars)`;
      }
      pStart = i + 1;
      eqIdx = -1;
    }
  }
  if (eqIdx !== -1 && qEnd - (eqIdx + 1) > 100) {
    return `query value exceeds 100 characters (${qEnd - (eqIdx + 1)} chars)`;
  }
  return null;
}

function indexOfBounded(text, code, from, to) {
  for (let i = from; i < to; i++) if (text.charCodeAt(i) === code) return i;
  return -1;
}

function checkImageUrlSuspiciousRange(text, urlStart, urlEnd) {
  if (urlEnd - urlStart < 7) return null;
  if (
    (text.charCodeAt(urlStart) | 0x20) !== 0x68 ||
    (text.charCodeAt(urlStart + 1) | 0x20) !== 0x74 ||
    (text.charCodeAt(urlStart + 2) | 0x20) !== 0x74 ||
    (text.charCodeAt(urlStart + 3) | 0x20) !== 0x70
  ) {
    return null;
  }

  let hostStart = -1;
  if (
    text.charCodeAt(urlStart + 4) === 0x3A &&
    text.charCodeAt(urlStart + 5) === 0x2F &&
    text.charCodeAt(urlStart + 6) === 0x2F
  ) {
    hostStart = urlStart + 7;
  } else if (
    urlEnd - urlStart >= 8 &&
    (text.charCodeAt(urlStart + 4) | 0x20) === 0x73 &&
    text.charCodeAt(urlStart + 5) === 0x3A &&
    text.charCodeAt(urlStart + 6) === 0x2F &&
    text.charCodeAt(urlStart + 7) === 0x2F
  ) {
    hostStart = urlStart + 8;
  } else {
    return null;
  }

  const hostEnd = isSimpleHttpHostRange(text, hostStart, urlEnd);
  if (hostEnd === -1) {
    return checkImageUrlSuspicious(text.slice(urlStart, urlEnd));
  }

  // Search only inside this URL: an unbounded indexOf scans to the end of the file
  // for every image link without "?" or "#", which made large files quadratic.
  const hashIdx = indexOfBounded(text, 0x23, hostEnd, urlEnd);
  const hashEnd = hashIdx !== -1 ? hashIdx : urlEnd;
  const qIdx = indexOfBounded(text, 0x3F, hostEnd, hashEnd);
  if (qIdx === -1) return null;
  return checkImageQueryRange(text, qIdx + 1, hashEnd);
}

const RE_TEMPLATE_QUERY = /[{}]|\$\{|%7b/i;

function checkImageUrlSuspicious(rawUrl) {
  if (rawUrl.length < 7) return null;
  const c0 = rawUrl.charCodeAt(0) | 0x20;
  if (c0 !== 0x68 || !/^https?:\/\//i.test(rawUrl)) return null;

  let hostname = '';
  const query = extractQueryBeforeFragment(rawUrl);
  try {
    const parsed = new URL(rawUrl);
    hostname = parsed.hostname;
  } catch {
    const m = rawUrl.match(/^https?:\/\/([^/?#]+)/i);
    if (!m) return null;
    const hostPort = m[1].slice(m[1].lastIndexOf('@') + 1);
    if (hostPort.startsWith('[')) {
      const endBracket = hostPort.indexOf(']');
      hostname = endBracket !== -1 ? hostPort.slice(0, endBracket + 1) : hostPort;
    } else {
      hostname = hostPort.split(':')[0];
    }
  }

  const bareHost = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;

  if (bareHost && isIP(bareHost) !== 0) {
    return `bare IP host (${bareHost})`;
  }

  if (query) {
    if (RE_TEMPLATE_QUERY.test(query)) {
      return 'template-like query parameter';
    }
    let pStart = 0;
    while (pStart <= query.length) {
      const ampIdx = query.indexOf('&', pStart);
      const pEnd = ampIdx === -1 ? query.length : ampIdx;
      const eqIdx = query.indexOf('=', pStart);
      if (eqIdx !== -1 && eqIdx < pEnd) {
        const valLen = pEnd - (eqIdx + 1);
        if (valLen > 100) {
          return `query value exceeds 100 characters (${valLen} chars)`;
        }
      }
      if (ampIdx === -1) break;
      pStart = ampIdx + 1;
    }
  }

  return null;
}

function isCommonMarkWhitespace(code) {
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0A ||
    code === 0x0D ||
    code === 0x0B ||
    code === 0x0C
  );
}

function isAsciiWhitespaceOrControl(code) {
  return code <= 0x20 || code === 0x7F;
}

function skipOptionalTitleAndClose(text, startIdx, state) {
  let i = startIdx;
  let sawWs = false;
  while (i < text.length && isCommonMarkWhitespace(text.charCodeAt(i))) {
    sawWs = true;
    i++;
  }
  if (i >= text.length) return -1;
  if (text.charCodeAt(i) === 0x29) return i + 1; // ')'
  if (!sawWs) return -1;

  const quote = text.charCodeAt(i);
  if (quote === 0x22 || quote === 0x27) { // '"' or "'"
    i++;
    const titleStart = i;
    const noCloseFrom = quote === 0x22 ? state.noDoubleQuoteFrom : state.noSingleQuoteFrom;
    if (titleStart >= noCloseFrom) return -1;
    let closed = false;
    while (i < text.length) {
      const code = text.charCodeAt(i);
      if (code === 0x5C && i + 1 < text.length) { // '\\'
        i += 2;
        continue;
      }
      if (code === quote) {
        i++;
        closed = true;
        break;
      }
      i++;
    }
    if (!closed) {
      if (quote === 0x22) {
        state.noDoubleQuoteFrom = Math.min(state.noDoubleQuoteFrom, titleStart);
      } else {
        state.noSingleQuoteFrom = Math.min(state.noSingleQuoteFrom, titleStart);
      }
      return -1;
    }
  } else if (quote === 0x28) { // '('
    i++;
    const titleStart = i;
    if (titleStart >= state.noParenTitleCloseFrom) return -1;
    let closed = false;
    while (i < text.length) {
      const code = text.charCodeAt(i);
      if (code === 0x5C && i + 1 < text.length) {
        i += 2;
        continue;
      }
      if (code === 0x28) return -1;
      if (code === 0x29) {
        i++;
        closed = true;
        break;
      }
      i++;
    }
    if (!closed) {
      state.noParenTitleCloseFrom = Math.min(state.noParenTitleCloseFrom, titleStart);
      return -1;
    }
  } else {
    return -1;
  }

  while (i < text.length && isCommonMarkWhitespace(text.charCodeAt(i))) {
    i++;
  }
  if (i < text.length && text.charCodeAt(i) === 0x29) {
    return i + 1;
  }
  return -1;
}

function analyzeUnbracketedSegment(text, state, segStart) {
  const stack = state.stack;
  const closeForOpen = state.closeForOpen;
  stack.length = 0;
  if (closeForOpen.size > 0) closeForOpen.clear();
  let topLevelClose = -1;
  let firstOpen = -1;
  let firstClose = -1;
  let j = segStart;

  while (j < text.length) {
    const code = text.charCodeAt(j);
    if (code === 0x5C && j + 1 < text.length) { // '\\'
      j += 2;
      continue;
    }
    if (code === 0x28) { // '('
      stack.push(j);
      j++;
      continue;
    }
    if (code === 0x29) { // ')'
      if (stack.length === 0) {
        if (topLevelClose === -1) {
          topLevelClose = j;
        }
      } else {
        const openIdx = stack.pop();
        if (stack.length === 0 && firstOpen === -1 && closeForOpen.size === 0) {
          firstOpen = openIdx;
          firstClose = j;
        } else {
          if (firstOpen !== -1) {
            closeForOpen.set(firstOpen, firstClose);
            firstOpen = -1;
          }
          closeForOpen.set(openIdx, j);
        }
      }
      j++;
      continue;
    }
    if (isAsciiWhitespaceOrControl(code)) {
      break;
    }
    j++;
  }

  state.segStart = segStart;
  state.segEnd = j;
  state.firstOpen = firstOpen;
  state.firstClose = firstClose;
  state.topLevelClose = topLevelClose;
  state.stackEmptyAtEnd = stack.length === 0;
  state.stackTop = stack.length > 0 ? stack[stack.length - 1] : -1;
}

function parseImageDestinationAndTitle(text, openParenIdx, state) {
  let i = openParenIdx + 1;
  while (i < text.length && isCommonMarkWhitespace(text.charCodeAt(i))) {
    i++;
  }
  if (i >= text.length) return false;

  const hasLeadingWs = i > openParenIdx + 1;
  let urlStart = 0;
  let urlEnd = 0;

  if (text.charCodeAt(i) === 0x3C) { // '<'
    i++;
    const start = i;
    if (start >= state.noAngleCloseFrom) return false;
    let closed = false;
    while (i < text.length) {
      const code = text.charCodeAt(i);
      if (code === 0x5C && i + 1 < text.length) { // '\\'
        i += 2;
        continue;
      }
      if (code === 0x3E) { // '>'
        urlStart = start;
        urlEnd = i;
        i++;
        closed = true;
        break;
      }
      if (code === 0x3C || code === 0x0D || code === 0x0A || code === 0x2028 || code === 0x2029) {
        return false;
      }
      i++;
    }
    if (!closed) {
      state.noAngleCloseFrom = Math.min(state.noAngleCloseFrom, start);
      return false;
    }
  } else if (hasLeadingWs) {
    if (state.segStart !== i) {
      analyzeUnbracketedSegment(text, state, i);
    }
    let destEnd;
    if (state.topLevelClose !== -1) {
      destEnd = state.topLevelClose;
    } else if (state.stackEmptyAtEnd) {
      destEnd = state.segEnd;
    } else {
      return false;
    }
    if (destEnd <= i) return false;
    urlStart = i;
    urlEnd = destEnd;
    i = destEnd;
  } else {
    if (openParenIdx < state.segStart || openParenIdx >= state.segEnd) {
      analyzeUnbracketedSegment(text, state, openParenIdx);
    }
    let destEnd;
    if (state.firstOpen === openParenIdx) {
      destEnd = state.firstClose;
    } else if (state.closeForOpen.has(openParenIdx)) {
      destEnd = state.closeForOpen.get(openParenIdx);
    } else if (state.stackTop === openParenIdx) {
      destEnd = state.segEnd;
    } else {
      return false;
    }
    if (destEnd <= openParenIdx + 1) return false;
    urlStart = openParenIdx + 1;
    urlEnd = destEnd;
    i = destEnd;
  }

  const endIdx = skipOptionalTitleAndClose(text, i, state);
  if (endIdx === -1) return false;
  state.urlStart = urlStart;
  state.urlEnd = urlEnd;
  state.parsedEndIdx = endIdx;
  return true;
}

export function detectGg012(text, linesCps, file, options = {}) {
  const agentFile = options.agentFile ?? isAgentInstructionFile(file);
  const findings = [];
  let lineStarts = null;
  const getLineStarts = () => lineStarts || (lineStarts = buildLineStarts(text));
  const positionAt = createLineColTracker(text, getLineStarts);
  const tw012Cap = createLineRuleCap(RULES.GG012.id, file, findings);
  const state = {
    segStart: -1,
    segEnd: -1,
    stack: [],
    closeForOpen: new Map(),
    firstOpen: -1,
    firstClose: -1,
    topLevelClose: -1,
    stackEmptyAtEnd: true,
    stackTop: -1,
    urlStart: 0,
    urlEnd: 0,
    parsedEndIdx: 0,
    noAngleCloseFrom: text.length,
    noDoubleQuoteFrom: text.length,
    noSingleQuoteFrom: text.length,
    noParenTitleCloseFrom: text.length
  };

  let pos = 0;
  while (pos < text.length) {
    const imgStart = text.indexOf('![', pos);
    if (imgStart === -1) break;
    const closeBracket = text.indexOf(']', imgStart + 2);
    if (closeBracket === -1) break;
    if (text.charCodeAt(closeBracket + 1) !== 0x28) {
      pos = closeBracket + 1;
      continue;
    }

    const openParenIdx = closeBracket + 1;
    if (!parseImageDestinationAndTitle(text, openParenIdx, state)) {
      pos = openParenIdx + 1;
      continue;
    }

    pos = state.parsedEndIdx;
    const reason = checkImageUrlSuspiciousRange(text, state.urlStart, state.urlEnd);
    if (!reason) continue;

    const lineCol = positionAt(imgStart);
    const matchCpLen = firstLineCodePointLength(text, imgStart, state.parsedEndIdx);
    const sev = agentFile ? 'high' : 'low';
    tw012Cap.add(
      lineCol.line,
      lineCol.column,
      sev,
      () => ({
        rule: RULES.GG012.id,
        severity: sev,
        file,
        line: lineCol.line,
        column: lineCol.column,
        message: `Suspicious markdown image URL (${sanitizeMessageText(reason)})`,
        evidence: formatLineMatchEvidence(text, linesCps, getLineStarts, lineCol.lineIdx, lineCol.column, imgStart, matchCpLen)
      }),
      () => formatLineMatchEvidence(text, linesCps, getLineStarts, lineCol.lineIdx, lineCol.column, imgStart, matchCpLen)
    );
  }
  tw012Cap.flush();

  return findings;
}

const FIXABLE_RULES = new Set(['GG001', 'GG002', 'GG003', 'GG004', 'GG005', 'GG006']);
export function isFixableRule(ruleId) {
  return FIXABLE_RULES.has(ruleId);
}

function collectTw001Removals(text, start, end, removals) {
  const tagPos = text.indexOf('\uDB40', start);
  if (tagPos === -1 || tagPos >= end) return;
  let u = start;
  while (u < end) {
    const cp = text.codePointAt(u);
    const step = cp > 0xFFFF ? 2 : 1;
    if (cp === 0x1F3F4) {
      const nextU = matchEmojiTagSequenceRaw(text, true, u, end);
      if (nextU !== -1) {
        u = nextU;
        continue;
      }
    }
    if (isTagChar(cp)) {
      removals.push({ start: u, end: u + step, rule: RULES.GG001.id });
    }
    u += step;
  }
}

function collectTw002Removals(text, start, end, removals) {
  if (!RE_HAS_BIDI.test(text.slice(start, end))) return;
  const stack = [];
  let isolateCount = 0;

  let u = start;
  while (u < end) {
    const cp = text.codePointAt(u);
    const step = cp > 0xFFFF ? 2 : 1;
    const ctrl = BIDI_CONTROLS.get(cp);
    if (!ctrl) {
      u += step;
      continue;
    }

    if (ctrl.role === 'open') {
      stack.push({ kind: ctrl.kind, u, step });
      if (ctrl.kind === 'isolate') isolateCount++;
    } else if (ctrl.kind === 'pdf') {
      const top = stack[stack.length - 1];
      if (top && (top.kind === 'embedding' || top.kind === 'override')) {
        stack.pop();
        if (top.kind === 'override') {
          removals.push({ start: top.u, end: top.u + top.step, rule: RULES.GG002.id });
          removals.push({ start: u, end: u + step, rule: RULES.GG002.id });
        }
      } else {
        removals.push({ start: u, end: u + step, rule: RULES.GG002.id });
      }
    } else if (ctrl.kind === 'pdi') {
      if (isolateCount === 0) {
        removals.push({ start: u, end: u + step, rule: RULES.GG002.id });
      } else {
        while (stack.length > 0 && stack[stack.length - 1].kind !== 'isolate') {
          const unclosed = stack.pop();
          removals.push({ start: unclosed.u, end: unclosed.u + unclosed.step, rule: RULES.GG002.id });
        }
        stack.pop();
        isolateCount--;
      }
    }

    u += step;
  }

  for (const unclosed of stack) {
    removals.push({ start: unclosed.u, end: unclosed.u + unclosed.step, rule: RULES.GG002.id });
  }
}

function createTw005FixCollector(text, removals) {
  const hanRegions = [];
  const hanBytes = [];

  function feedLine(start, end) {
    let hasVs = false;
    for (let k = start; k < end; k++) {
      const code = text.charCodeAt(k);
      if ((code >= 0xFE00 && code <= 0xFE0F) || code === 0xDB40) {
        hasVs = true;
        break;
      }
    }
    if (!hasVs) return;

    let u = start;
    while (u < end) {
      const cp = text.codePointAt(u);
      const step = cp > 0xFFFF ? 2 : 1;
      const nextU = u + step;
      if (nextU < end) {
        const nextCp = text.codePointAt(nextU);
        if (isIdeographicVariationSelector(nextCp) && RE_HAN.test(chAtRaw(text, true, u))) {
          const byteStart = hanBytes.length;
          const ivSpans = [];
          while (u < end) {
            const curCp = text.codePointAt(u);
            const curStep = curCp > 0xFFFF ? 2 : 1;
            const vsU = u + curStep;
            if (vsU >= end) break;
            const vsCp = text.codePointAt(vsU);
            if (!isIdeographicVariationSelector(vsCp) || !RE_HAN.test(chAtRaw(text, true, u))) break;
            const vsStep = vsCp > 0xFFFF ? 2 : 1;
            hanBytes.push(variationSelectorByte(vsCp));
            ivSpans.push({ start: vsU, end: vsU + vsStep });
            u = vsU + vsStep;
          }
          hanRegions.push({ byteStart, byteEnd: hanBytes.length, ivSpans });
          continue;
        }
      }

      const tier = classifyVariationSelectorRaw(text, true, start, u, cp);
      if (tier === 'medium' || tier === 'high') {
        removals.push({ start: u, end: u + step, rule: RULES.GG005.id });
      }
      u += step;
    }
  }

  function finish() {
    const contributing = getContributingHanRegions(hanRegions, hanBytes);
    for (const region of contributing) {
      for (const span of region.ivSpans) {
        removals.push({ start: span.start, end: span.end, rule: RULES.GG005.id });
      }
    }
  }

  return { feedLine, finish };
}

function createFixDensityTracker(removals) {
  const scriptJoiners = [];
  const flaggedRegions = [];
  let globalLeft = 0;
  let regStart = -1;
  let regEnd = -1;

  function pushScriptJoiner(slot, u, step) {
    const right = scriptJoiners.length;
    scriptJoiners.push({ slot, start: u, end: u + step });
    while (slot - scriptJoiners[globalLeft].slot >= GG006_WINDOW_SIZE) {
      globalLeft++;
    }
    const windowCount = right - globalLeft + 1;
    if (windowCount >= GG006_MEDIUM_JOINERS) {
      if (regStart === -1) {
        regStart = globalLeft;
        regEnd = right;
      } else if (globalLeft <= regEnd) {
        regEnd = right;
      } else {
        flaggedRegions.push([regStart, regEnd]);
        regStart = globalLeft;
        regEnd = right;
      }
    }
  }

  function finish() {
    if (regStart !== -1) {
      flaggedRegions.push([regStart, regEnd]);
    }
    for (const [rStart, rEnd] of flaggedRegions) {
      for (let idx = rStart; idx <= rEnd; idx++) {
        const item = scriptJoiners[idx];
        removals.push({ start: item.start, end: item.end, rule: RULES.GG006.id });
      }
    }
  }

  return { pushScriptJoiner, finish };
}

function createInvisibleAndJoinersFixCollector(text, removals) {
  let joinerScriptCount = 0;
  let zwspScriptCount = 0;
  const joinerTracker = createFixDensityTracker(removals);
  const zwspTracker = createFixDensityTracker(removals);
  const tw006Runs = [];

  function feedLine(start, end, lineIdx) {
    let u = start;
    let cpIdx = 0;

    while (u < end) {
      const cp = text.codePointAt(u);
      const step = cp > 0xFFFF ? 2 : 1;

      if (cp < 0x0600) {
        u += step;
        cpIdx++;
        continue;
      }

      if (isJoinerScriptCp(cp)) joinerScriptCount++;
      if (cp >= 0x0E00 && isZwspScriptCp(cp)) zwspScriptCount++;

      if (!isTw004Char(cp, lineIdx, cpIdx)) {
        u += step;
        cpIdx++;
        continue;
      }

      const runStartU = u;
      const runStartCp = cpIdx;
      while (u < end) {
        const rcp = text.codePointAt(u);
        if (!isTw004Char(rcp, lineIdx, cpIdx)) break;
        u += rcp > 0xFFFF ? 2 : 1;
        cpIdx++;
      }
      const runEndU = u;
      const runLen = cpIdx - runStartCp;

      if (runLen >= 4) {
        let pU = runStartU;
        while (pU < runEndU) {
          const pCp = text.codePointAt(pU);
          const pStep = pCp > 0xFFFF ? 2 : 1;
          removals.push({ start: pU, end: pU + pStep, rule: RULES.GG003.id });
          pU += pStep;
        }
        continue;
      }

      let jU = runStartU;
      while (jU < runEndU) {
        const subCp = text.codePointAt(jU);
        const subStep = subCp > 0xFFFF ? 2 : 1;
        if (isJoiner(subCp)) {
          let kU = jU + subStep;
          let joinerRunLen = 1;
          while (kU < runEndU) {
            const kcp = text.codePointAt(kU);
            if (!isJoiner(kcp)) break;
            kU += kcp > 0xFFFF ? 2 : 1;
            joinerRunLen++;
          }
          const inScript = isJoinerScriptContextRaw(text, true, start, end, jU, kU);

          if (joinerRunLen >= 2 && inScript) {
            const slot = getJoinerSlotRaw(text, true, start, jU, joinerScriptCount, false);
            const runSpans = [];
            let mU = jU;
            while (mU < kU) {
              const mCp = text.codePointAt(mU);
              const mStep = mCp > 0xFFFF ? 2 : 1;
              joinerTracker.pushScriptJoiner(slot, mU, mStep);
              runSpans.push({ start: mU, end: mU + mStep });
              mU += mStep;
            }
            tw006Runs.push(runSpans);
            jU = kU;
            continue;
          }

          if (joinerRunLen === 1) {
            if (isEmojiZwjContextRaw(text, true, start, end, jU)) {
              jU = kU;
              continue;
            }
            if (inScript) {
              const slot = getJoinerSlotRaw(text, true, start, jU, joinerScriptCount, false);
              joinerTracker.pushScriptJoiner(slot, jU, subStep);
              jU = kU;
              continue;
            }
          }
        } else if (subCp === 0x200B) {
          let kU = jU + subStep;
          let zwspRunLen = 1;
          while (kU < runEndU && text.codePointAt(kU) === 0x200B) {
            kU += 1;
            zwspRunLen++;
          }
          if (isZwspScriptContextRaw(text, true, start, end, jU, kU)) {
            const slot = getJoinerSlotRaw(text, true, start, jU, zwspScriptCount, true);
            if (zwspRunLen >= 2) {
              const runSpans = [];
              for (let mU = jU; mU < kU; mU++) {
                zwspTracker.pushScriptJoiner(slot, mU, 1);
                runSpans.push({ start: mU, end: mU + 1 });
              }
              tw006Runs.push(runSpans);
            } else {
              zwspTracker.pushScriptJoiner(slot, jU, 1);
            }
            jU = kU;
            continue;
          }
        }

        while (jU < runEndU && !isExemptOrScriptJoinerRunRaw(text, true, start, end, jU, runEndU)) {
          const jcp = text.codePointAt(jU);
          const jStep = jcp > 0xFFFF ? 2 : 1;
          removals.push({ start: jU, end: jU + jStep, rule: RULES.GG004.id });
          jU += jStep;
        }
      }
    }
  }

  function finish() {
    joinerTracker.finish();
    zwspTracker.finish();
    for (const runSpans of tw006Runs) {
      for (const span of runSpans) {
        removals.push({ start: span.start, end: span.end, rule: RULES.GG006.id });
      }
    }
  }

  return { feedLine, finish };
}

function collectSortedFixRemovals(source) {
  const rawRemovals = [];
  const invisibleFixer = createInvisibleAndJoinersFixCollector(source, rawRemovals);
  const hasTw001 = source.includes('\uDB40');
  const hasTw002 = RE_HAS_BIDI.test(source);
  const hasTw005 = RE_HAS_VS.test(source);
  const tw005Fixer = hasTw005 ? createTw005FixCollector(source, rawRemovals) : null;

  forEachLineRange(source, (start, end, lineIdx) => {
    invisibleFixer.feedLine(start, end, lineIdx);
    if (hasTw001) collectTw001Removals(source, start, end, rawRemovals);
    if (hasTw002) collectTw002Removals(source, start, end, rawRemovals);
    if (tw005Fixer) tw005Fixer.feedLine(start, end);
  });
  invisibleFixer.finish();
  if (tw005Fixer) tw005Fixer.finish();

  if (rawRemovals.length === 0) {
    return { removals: [], byRule: {} };
  }

  rawRemovals.sort((a, b) => a.start - b.start || a.end - b.end);
  const removals = [];
  const byRule = Object.create(null);
  let cursor = 0;
  for (const r of rawRemovals) {
    if (r.start < cursor) continue;
    removals.push(r);
    cursor = r.end;
    byRule[r.rule] = (byRule[r.rule] || 0) + 1;
  }
  return { removals, byRule };
}

export function fixText(text) {
  const source = typeof text === 'string' ? text : String(text ?? '');
  const { removals, byRule } = collectSortedFixRemovals(source);

  if (removals.length === 0) {
    return { text: source, removedCount: 0, byRule: {} };
  }

  const parts = [];
  let cursor = 0;
  for (const r of removals) {
    if (r.start > cursor) {
      parts.push(source.slice(cursor, r.start));
    }
    cursor = r.end;
  }
  if (cursor < source.length) {
    parts.push(source.slice(cursor));
  }

  return { text: parts.join(''), removedCount: removals.length, byRule };
}

/**
 * Fix GG001-GG006 characters directly on a raw UTF-8 byte Buffer, refusing invalid UTF-8
 * and verifying every unchanged and removed slice round-trips byte-for-byte.
 */
export function fixUtf8Buffer(rawBytes) {
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let source;
  try {
    source = decoder.decode(rawBytes);
  } catch {
    return { ok: false, error: 'not valid UTF-8; not modified' };
  }

  const { removals, byRule } = collectSortedFixRemovals(source);
  if (removals.length === 0) {
    return { ok: true, buffer: rawBytes, removedCount: 0, byRule: {} };
  }

  const chunks = [];
  let strCursor = 0;
  let byteCursor = 0;

  for (const r of removals) {
    if (r.start > strCursor) {
      const keptStr = source.slice(strCursor, r.start);
      const keptExpected = Buffer.from(keptStr, 'utf8');
      const keptOrig = rawBytes.subarray(byteCursor, byteCursor + keptExpected.length);
      if (keptOrig.length !== keptExpected.length || Buffer.compare(keptOrig, keptExpected) !== 0) {
        return { ok: false, error: 'not valid UTF-8; not modified' };
      }
      chunks.push(keptOrig);
      byteCursor += keptExpected.length;
    }

    const remStr = source.slice(r.start, r.end);
    const remExpected = Buffer.from(remStr, 'utf8');
    const remOrig = rawBytes.subarray(byteCursor, byteCursor + remExpected.length);
    if (remOrig.length !== remExpected.length || Buffer.compare(remOrig, remExpected) !== 0) {
      return { ok: false, error: 'not valid UTF-8; not modified' };
    }
    byteCursor += remExpected.length;
    strCursor = r.end;
  }

  if (strCursor < source.length) {
    const tailStr = source.slice(strCursor);
    const tailExpected = Buffer.from(tailStr, 'utf8');
    const tailOrig = rawBytes.subarray(byteCursor);
    if (tailOrig.length !== tailExpected.length || Buffer.compare(tailOrig, tailExpected) !== 0) {
      return { ok: false, error: 'not valid UTF-8; not modified' };
    }
    chunks.push(tailOrig);
    byteCursor += tailOrig.length;
  } else if (byteCursor !== rawBytes.length) {
    return { ok: false, error: 'not valid UTF-8; not modified' };
  }

  return {
    ok: true,
    buffer: Buffer.concat(chunks),
    removedCount: removals.length,
    byRule
  };
}

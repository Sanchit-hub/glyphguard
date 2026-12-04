import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  linkSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeSync
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import {
  detectLineRules,
  detectGg010AndTw011,
  detectGg012,
  fixUtf8Buffer,
  isAgentInstructionFile
} from './rules.js';
import { applyPolicy, createExcludeMatcher } from './policy.js';

// On Windows, the native call also expands short 8.3 names (like RUNNER~1), so paths from git and
// from the user compare equal.
export function realPath(p) {
  return process.platform === 'win32' ? realpathSync.native(p) : realpathSync(p);
}

export const DEFAULT_MAX_SIZE = 5_000_000;
const BINARY_CHECK_BYTES = 8000;
export const SKIP_DIRS = new Set(['.git', 'node_modules', '.office']);

export const SEVERITY_RANK = Object.freeze(
  Object.assign(Object.create(null), {
    none: 0,
    low: 1,
    medium: 2,
    high: 3
  })
);

function scanTextWithStats(text, { file = '<input>', agentFilePath = file, rules = null, inlineIgnore = true } = {}) {
  const source = typeof text === 'string' ? text : String(text ?? '');
  const agentFile = isAgentInstructionFile(agentFilePath);

  const tw010And11 = detectGg010AndTw011(source, null, file, { agentFile });
  const tw012 = detectGg012(source, null, file, { agentFile });
  const lineResult = detectLineRules(source, file);
  const policy = applyPolicy(
    [...lineResult.findings, ...tw010And11, ...tw012],
    source,
    { rules, inlineIgnore }
  );
  const findings = policy.findings;

  if (agentFile) {
    for (const f of findings) {
      f.agentFile = true;
    }
  }

  findings.sort((a, b) =>
    a.line - b.line ||
    a.column - b.column ||
    a.rule.localeCompare(b.rule)
  );

  return {
    findings,
    suppressed: policy.suppressed,
    disabled: policy.disabled,
    joinersExempted: lineResult.joinersExempted,
    invisibleExempted: lineResult.invisibleExempted
  };
}

export function scanText(text, { file = '<input>', rules = null, inlineIgnore = true } = {}) {
  return scanTextWithStats(text, { file, rules, inlineIgnore }).findings;
}

export function scanTextDetailed(text, { file = '<input>', rules = null, inlineIgnore = true } = {}) {
  return scanTextWithStats(text, { file, rules, inlineIgnore });
}

function isBinaryBuffer(buf) {
  const probeLen = Math.min(buf.length, BINARY_CHECK_BYTES);
  return buf.subarray(0, probeLen).includes(0);
}

function isBinaryFile(filePath, size) {
  if (size === 0) return false;
  const probeLen = Math.min(size, BINARY_CHECK_BYTES);
  const fd = openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(probeLen);
    let offset = 0;
    while (offset < probeLen) {
      const n = readSync(fd, buf, offset, probeLen - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).includes(0);
  } finally {
    closeSync(fd);
  }
}

function bufferDirname(buf) {
  const sepByte = sep.charCodeAt(0);
  const idx = buf.lastIndexOf(sepByte);
  if (idx === -1) return Buffer.from('.', 'utf8');
  if (idx === 0) return Buffer.from(sep, 'utf8');
  return buf.subarray(0, idx);
}

function bufferJoin(dirBuf, nameStr) {
  const nameBuf = Buffer.from(nameStr, 'utf8');
  const sepBuf = Buffer.from(sep, 'utf8');
  if (dirBuf.length === 0) return nameBuf;
  if (dirBuf[dirBuf.length - 1] === sepBuf[0]) {
    return Buffer.concat([dirBuf, nameBuf]);
  }
  return Buffer.concat([dirBuf, sepBuf, nameBuf]);
}

export function isPathInsideRoot(rootReal, fileReal, allowEqual = false) {
  if (fileReal === rootReal) {
    return allowEqual;
  }
  const prefix = rootReal.endsWith(sep) ? rootReal : rootReal + sep;
  return fileReal.startsWith(prefix);
}

/**
 * Verify that filePath/fsPath is contained inside rootReal and that neither the file
 * nor any parent component between rootPath and filePath is a symbolic link.
 */
export function verifyPathSafety(rootPath, rootReal, filePath, fsPath = filePath, relSegments = null) {
  let rootStat;
  try {
    rootStat = lstatSync(rootPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { ok: false, code: 'ENOENT', reason: 'path does not exist' };
    }
    throw err;
  }
  if (rootStat.isSymbolicLink()) {
    return { ok: false, reason: 'path traverses symlink or escapes root' };
  }
  const allowEqual = rootStat.isFile();

  let segments;
  if (Array.isArray(relSegments)) {
    segments = relSegments;
  } else {
    if (Buffer.isBuffer(filePath) || Buffer.isBuffer(rootPath)) {
      return { ok: false, reason: 'path traverses symlink or escapes root' };
    }
    const rel = relative(resolve(rootPath), resolve(filePath));
    if (rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel)) {
      return { ok: false, reason: 'path traverses symlink or escapes root' };
    }
    segments = rel ? rel.split(sep).filter(Boolean) : [];
  }

  if (!allowEqual && segments.length === 0) {
    return { ok: false, reason: 'path traverses symlink or escapes root' };
  }

  if (segments.length === 0) {
    if (!rootStat.isFile()) {
      return { ok: false, code: 'NOT_FILE', reason: 'not a regular file' };
    }
  } else {
    const useBuf = Buffer.isBuffer(fsPath) || Buffer.isBuffer(rootPath) || segments.some((s) => Buffer.isBuffer(s));
    const sepBuf = Buffer.from(sep, 'utf8');
    let cur = useBuf ? (Buffer.isBuffer(rootPath) ? rootPath : Buffer.from(rootPath, 'utf8')) : rootPath;

    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i];
      if (useBuf) {
        const segBuf = Buffer.isBuffer(seg) ? seg : Buffer.from(seg, 'utf8');
        cur = cur.length > 0 && cur[cur.length - 1] === sepBuf[0]
          ? Buffer.concat([cur, segBuf])
          : Buffer.concat([cur, sepBuf, segBuf]);
      } else {
        cur = join(cur, seg);
      }
      let st;
      try {
        st = lstatSync(cur);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          return { ok: false, code: 'ENOENT', reason: 'file does not exist' };
        }
        throw err;
      }
      if (st.isSymbolicLink()) {
        return { ok: false, reason: 'path traverses symlink or escapes root' };
      }
      if (i < segments.length - 1 && !st.isDirectory()) {
        return { ok: false, reason: 'path traverses symlink or escapes root' };
      }
      if (i === segments.length - 1 && !st.isFile()) {
        return { ok: false, code: 'NOT_FILE', reason: 'not a regular file' };
      }
    }
  }

  let fileReal;
  try {
    fileReal = realPath(fsPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { ok: false, code: 'ENOENT', reason: 'file does not exist' };
    }
    throw err;
  }

  if (!isPathInsideRoot(rootReal, fileReal, allowEqual)) {
    return { ok: false, reason: 'path traverses symlink or escapes root' };
  }

  return { ok: true, fileReal };
}

function isTargetDescriptor(item) {
  return Boolean(item && typeof item === 'object' && !Buffer.isBuffer(item) && Object.hasOwn(item, 'fsPath'));
}

function walkPaths(paths, options, onFile) {
  const pathList = Array.isArray(paths) ? paths : [paths];
  const maxSize = options.maxSize ?? DEFAULT_MAX_SIZE;
  const failOnSkip = Boolean(options.failOnSkip);
  const keepRawBytes = Boolean(options.keepRawBytes);
  const verifySafety = Boolean(options.verifySafety);
  const isExcluded = typeof options.exclude === 'function'
    ? options.exclude
    : createExcludeMatcher(options.exclude);
  let filesExcluded = 0;

  function excludedPath(p, rootPath) {
    if (!isExcluded) return false;
    const str = Buffer.isBuffer(p) ? p.toString('utf8') : String(p);
    const rel = rootPath === undefined ? relative(process.cwd(), resolve(str)) : relative(String(rootPath), str);
    const candidates = [str, rel];
    return candidates.some((c) => {
      // Only the platform separator is a separator: on POSIX a backslash is part of a file name.
      const norm = sep === '/' ? c : c.split(sep).join('/');
      return norm !== '' && !norm.startsWith('../') && isExcluded(norm);
    });
  }

  let filesScanned = 0;
  let filesSkipped = 0;
  let filesSkippedForSize = 0;
  let filesSkippedUnreadable = 0;
  let filesSkippedUnsafe = 0;
  const skippedFiles = [];

  function recordUnsafeSkip(filePath, reason) {
    filesSkipped++;
    filesSkippedUnsafe++;
    skippedFiles.push({ file: filePath, reason });
  }

  function recordMissingSkip(filePath, rootInfo) {
    if (!rootInfo.ignoreMissing) recordUnsafeSkip(filePath, 'file does not exist');
  }

  function processFile(filePath, fsPath, stat, rootInfo, shouldVerify) {
    if (shouldVerify) {
      const safe = verifyPathSafety(
        rootInfo.rootPath,
        rootInfo.rootReal,
        filePath,
        fsPath,
        rootInfo.relSegments
      );
      if (!safe.ok) {
        if (safe.code === 'ENOENT' && rootInfo.changedTarget) {
          recordMissingSkip(filePath, rootInfo);
          return;
        }
        if (safe.code === 'NOT_FILE') {
          return;
        }
        if (safe.code === 'ENOENT') {
          if (!failOnSkip) {
            throw Object.assign(new Error(`ENOENT: no such file or directory, lstat '${filePath}'`), { code: 'ENOENT' });
          }
          filesSkipped++;
          filesSkippedUnreadable++;
          return;
        }
        recordUnsafeSkip(filePath, safe.reason);
        return;
      }
    }

    if (keepRawBytes) {
      let fd;
      let fdStat;
      let rawBytes;
      try {
        fd = openSync(fsPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      } catch (err) {
        if (err && err.code === 'ELOOP') {
          recordUnsafeSkip(filePath, 'path traverses symlink or escapes root');
          return;
        }
        if (err && err.code === 'ENOENT' && rootInfo.changedTarget) {
          recordMissingSkip(filePath, rootInfo);
          return;
        }
        if (!failOnSkip) throw err;
        filesSkipped++;
        filesSkippedUnreadable++;
        return;
      }
      try {
        fdStat = fstatSync(fd, { bigint: true });
        if (!fdStat.isFile()) {
          return;
        }
        if (fdStat.size > BigInt(maxSize)) {
          filesSkipped++;
          filesSkippedForSize++;
          return;
        }
        rawBytes = readFileSync(fd);
      } catch (err) {
        if (!failOnSkip) throw err;
        filesSkipped++;
        filesSkippedUnreadable++;
        return;
      } finally {
        closeSync(fd);
      }

      if (isBinaryBuffer(rawBytes)) {
        filesSkipped++;
        return;
      }
      filesScanned++;
      const status = onFile(filePath, fdStat, rawBytes, { fsPath, rootInfo });
      if (status && status.skippedReason) {
        filesSkipped++;
        filesSkippedUnsafe++;
        skippedFiles.push({ file: filePath, reason: status.skippedReason });
      }
      return;
    }

    let fileStat = stat;
    if (!fileStat) {
      try {
        fileStat = lstatSync(fsPath);
      } catch (err) {
        if (err && err.code === 'ENOENT' && rootInfo.changedTarget) {
          recordMissingSkip(filePath, rootInfo);
          return;
        }
        if (!failOnSkip) throw err;
        filesSkipped++;
        filesSkippedUnreadable++;
        return;
      }
      if (fileStat.isSymbolicLink()) {
        recordUnsafeSkip(filePath, 'path traverses symlink or escapes root');
        return;
      }
      if (!fileStat.isFile()) {
        return;
      }
    }

    if (fileStat.size > maxSize) {
      filesSkipped++;
      filesSkippedForSize++;
      return;
    }
    let content;
    try {
      if (isBinaryFile(fsPath, fileStat.size)) {
        filesSkipped++;
        return;
      }
      content = readFileSync(fsPath, 'utf8');
    } catch (err) {
      if (err.code === 'ENOENT' && rootInfo.changedTarget) {
        recordMissingSkip(filePath, rootInfo);
        return;
      }
      if (!failOnSkip) throw err;
      filesSkipped++;
      filesSkippedUnreadable++;
      return;
    }
    filesScanned++;
    onFile(filePath, fileStat, content, { fsPath, rootInfo });
  }

  function visit(targetPath, isRoot, rootInfo) {
    if (isRoot && excludedPath(targetPath)) {
      filesExcluded++;
      return;
    }
    const stat = lstatSync(targetPath);
    if (stat.isSymbolicLink()) {
      if (isRoot) {
        recordUnsafeSkip(String(targetPath), 'path traverses symlink or escapes root');
      }
      return;
    }
    const curRootInfo = rootInfo || {
      rootPath: targetPath,
      rootReal: realPath(targetPath),
      relSegments: null,
      ignoreMissing: false
    };
    if (stat.isDirectory()) {
      let entries;
      try {
        entries = readdirSync(targetPath).sort();
      } catch (err) {
        if (!failOnSkip || isRoot) throw err;
        filesSkipped++;
        filesSkippedUnreadable++;
        return;
      }
      for (const name of entries) {
        const childPath = join(targetPath, name);
        let childStat;
        try {
          childStat = lstatSync(childPath);
        } catch (err) {
          if (!failOnSkip) throw err;
          filesSkipped++;
          filesSkippedUnreadable++;
          continue;
        }
        if (childStat.isSymbolicLink()) {
          continue;
        }
        if (excludedPath(childPath, curRootInfo.rootPath)) {
          filesExcluded++;
          continue;
        }
        if (childStat.isDirectory()) {
          if (SKIP_DIRS.has(name)) {
            continue;
          }
          visit(childPath, false, curRootInfo);
        } else if (childStat.isFile()) {
          processFile(childPath, childPath, childStat, curRootInfo, verifySafety);
        }
      }
      return;
    }
    if (stat.isFile()) {
      processFile(targetPath, targetPath, stat, curRootInfo, verifySafety);
    }
  }

  for (const item of pathList) {
    if (isTargetDescriptor(item)) {
      if (excludedPath(item.file, item.excludeBase)) {
        filesExcluded++;
        continue;
      }
      processFile(
        item.file,
        item.fsPath,
        null,
        {
          rootPath: item.rootPath,
          rootReal: item.rootReal,
          relSegments: item.relSegments ?? null,
          changedTarget: true,
          ignoreMissing: item.ignoreMissing ?? true
        },
        true
      );
    } else {
      visit(item, true, null);
    }
  }

  return {
    filesScanned,
    filesSkipped,
    filesSkippedForSize,
    filesSkippedUnreadable,
    filesSkippedUnsafe,
    filesExcluded,
    skippedFiles
  };
}

export function scanPaths(paths, options = {}) {
  const findings = [];
  let joinersExempted = 0;
  let invisibleExempted = 0;
  let suppressed = 0;
  let disabled = 0;
  const rules = options.rules ?? null;
  const inlineIgnore = options.inlineIgnore ?? true;

  const stats = walkPaths(paths, options, (filePath, _stat, content, meta) => {
    let agentFilePath = filePath;
    if (meta && meta.fsPath) {
      try {
        agentFilePath = realPath(meta.fsPath);
      } catch {
        agentFilePath = Buffer.isBuffer(meta.fsPath) ? meta.fsPath.toString('utf8') : meta.fsPath;
      }
    }
    const fileResult = scanTextWithStats(content, { file: filePath, agentFilePath, rules, inlineIgnore });
    suppressed += fileResult.suppressed;
    disabled += fileResult.disabled;
    joinersExempted += fileResult.joinersExempted;
    invisibleExempted += fileResult.invisibleExempted;
    for (const f of fileResult.findings) {
      findings.push(f);
    }
  });

  findings.sort((a, b) =>
    a.file.localeCompare(b.file) ||
    a.line - b.line ||
    a.column - b.column ||
    a.rule.localeCompare(b.rule)
  );

  return {
    findings,
    filesScanned: stats.filesScanned,
    filesSkipped: stats.filesSkipped,
    filesSkippedForSize: stats.filesSkippedForSize,
    filesSkippedUnreadable: stats.filesSkippedUnreadable,
    filesSkippedUnsafe: stats.filesSkippedUnsafe,
    filesExcluded: stats.filesExcluded,
    skippedFiles: stats.skippedFiles,
    suppressed,
    disabled,
    joinersExempted,
    invisibleExempted
  };
}

let tempCounter = 0;

function writeFileAtomically(fsPath, filePath, contentBuf, origStat, origBytes, rootInfo, options) {
  const preCheck = verifyPathSafety(
    rootInfo.rootPath,
    rootInfo.rootReal,
    filePath,
    fsPath,
    rootInfo.relSegments
  );
  if (!preCheck.ok) {
    return { ok: false, reason: preCheck.reason };
  }

  const useBuf = Buffer.isBuffer(fsPath);
  const dir = useBuf ? bufferDirname(fsPath) : dirname(fsPath);
  const fileMode = Number(origStat.mode) & 0o7777;
  let tmpPath;
  let fd;
  for (let attempt = 0; attempt < 10; attempt++) {
    const tmpName = `.glyphguard-fix-${process.pid}-${Date.now()}-${tempCounter++}.tmp`;
    tmpPath = useBuf ? bufferJoin(dir, tmpName) : join(dir, tmpName);
    try {
      fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, fileMode);
      break;
    } catch (err) {
      if (err && err.code === 'EEXIST') continue;
      throw err;
    }
  }
  if (fd === undefined) {
    throw new Error(`Could not create temporary file in ${filePath}`);
  }
  try {
    let written = 0;
    while (written < contentBuf.length) {
      written += writeSync(fd, contentBuf, written, contentBuf.length - written);
    }
  } catch (err) {
    try { closeSync(fd); } catch {}
    try { unlinkSync(tmpPath); } catch {}
    throw err;
  }
  closeSync(fd);

  try {
    chmodSync(tmpPath, fileMode);
    if (typeof options.beforeRename === 'function') {
      options.beforeRename(filePath, tmpPath);
    }

    const postCheck = verifyPathSafety(
      rootInfo.rootPath,
      rootInfo.rootReal,
      filePath,
      fsPath,
      rootInfo.relSegments
    );
    if (!postCheck.ok) {
      return { ok: false, reason: postCheck.reason };
    }

    const backupPath = useBuf ? Buffer.concat([tmpPath, Buffer.from('.bak')]) : tmpPath + '.bak';
    closeSync(openSync(backupPath, 'wx', 0o600));
    try {
      renameSync(fsPath, backupPath);
    } catch (err) {
      unlinkSync(backupPath);
      if (err.code === 'ENOENT') {
        return { ok: false, reason: 'file changed during fix; not modified' };
      }
      throw err;
    }

    function install(sourcePath) {
      try {
        linkSync(sourcePath, fsPath);
        return true;
      } catch (err) {
        if (err.code === 'EEXIST') return false;
        if (!['EPERM', 'ENOTSUP', 'EOPNOTSUPP'].includes(err.code)) throw err;
      }

      options.onWarning?.(`Hard links unavailable for ${filePath}. The fix race window is not closed on this filesystem.`);
      if (lstatSync(fsPath, { throwIfNoEntry: false })) return false;
      renameSync(sourcePath, fsPath);
      return true;
    }

    function concurrentSave() {
      return {
        ok: false,
        reason: `file changed during fix; your new version was kept, original saved at ${backupPath}`
      };
    }

    try {
      options.afterBackupRename?.(filePath, backupPath);
      const backupStat = lstatSync(backupPath, { bigint: true });
      let unchanged = false;
      if (backupStat.isFile()) {
        const backupFd = openSync(backupPath,
          constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
        try {
          const freshStat = fstatSync(backupFd, { bigint: true });
          unchanged = freshStat.isFile() &&
            freshStat.size === origStat.size &&
            freshStat.mtimeNs === origStat.mtimeNs &&
            freshStat.mode === origStat.mode &&
            readFileSync(backupFd).equals(origBytes);
        } finally {
          closeSync(backupFd);
        }
      }

      options.afterBackupCompare?.(filePath, backupPath);
      // Use the same no-clobber operation to install the fix or restore a changed file.
      if (!install(unchanged ? tmpPath : backupPath)) return concurrentSave();
      try {
        unlinkSync(backupPath);
      } catch (err) {
        if (err.code !== 'ENOENT') throw err;
      }
      return unchanged ? { ok: true } : { ok: false, reason: 'file changed during fix; not modified' };
    } catch (err) {
      return { ok: false, reason: `${err.message}; original saved at ${backupPath}` };
    }
  } finally {
    try { unlinkSync(tmpPath); } catch {}
  }
}

export function fixPaths(paths, options = {}) {
  const fixedFiles = [];
  const stats = walkPaths(
    paths,
    { ...options, keepRawBytes: true, verifySafety: true },
    (filePath, origStat, rawBytes, meta) => {
      const fixed = fixUtf8Buffer(rawBytes);
      if (!fixed.ok) {
        return { skippedReason: fixed.error };
      }
      if (fixed.removedCount === 0) {
        return;
      }
      const writeRes = writeFileAtomically(
        meta.fsPath,
        filePath,
        fixed.buffer,
        origStat,
        rawBytes,
        meta.rootInfo,
        options
      );
      if (!writeRes.ok) {
        return { skippedReason: writeRes.reason };
      }
      fixedFiles.push({
        file: filePath,
        removedCount: fixed.removedCount,
        byRule: fixed.byRule
      });
    }
  );

  return {
    fixedFiles,
    skippedFiles: stats.skippedFiles,
    filesScanned: stats.filesScanned,
    filesSkipped: stats.filesSkipped,
    filesSkippedForSize: stats.filesSkippedForSize,
    filesSkippedUnreadable: stats.filesSkippedUnreadable,
    filesSkippedUnsafe: stats.filesSkippedUnsafe
  };
}

export function summarizeFindings(findings) {
  const summary = { high: 0, medium: 0, low: 0, total: findings.length };
  for (const f of findings) {
    if (f.severity === 'high' || f.severity === 'medium' || f.severity === 'low') {
      summary[f.severity]++;
    }
  }
  return summary;
}

export function exceedsFailOn(findings, failOn = 'high') {
  if (failOn === 'none') return false;
  if (typeof failOn !== 'string' || !Object.hasOwn(SEVERITY_RANK, failOn)) {
    throw new Error(`Invalid fail-on level: ${failOn}`);
  }
  const threshold = SEVERITY_RANK[failOn];
  return findings.some((f) => {
    const rank = Object.hasOwn(SEVERITY_RANK, f.severity) ? SEVERITY_RANK[f.severity] : 0;
    return rank >= threshold;
  });
}

export { RULES } from './rules.js';
export {
  CONFIG_FILE_NAME,
  applyPolicy,
  compileGlob,
  createExcludeMatcher,
  loadConfigFile,
  normalizeConfig,
  parseInlineDirectives
} from './policy.js';

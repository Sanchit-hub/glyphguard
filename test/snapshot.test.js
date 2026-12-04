import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanPaths, scanText } from '../src/scan.js';
import { buildSnapshotCases } from './snapshot-cases.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const snapshotPath = join(__dirname, 'fixtures', 'before-snapshot.json');
const beforeSnapshot = JSON.parse(readFileSync(snapshotPath, 'utf8'));

function normalizeFindings(findings) {
  return findings.map((f) => ({
    rule: f.rule,
    severity: f.severity,
    line: f.line,
    column: f.column,
    message: f.message,
    evidence: f.evidence,
    ...(f.agentFile ? { agentFile: true } : {})
  }));
}

test('findings (rule, severity, line, column, message, evidence) match pre-optimization snapshot across all corpus and malicious inputs', () => {
  const cases = buildSnapshotCases();
  assert.equal(cases.length, Object.keys(beforeSnapshot).length);

  for (const c of cases) {
    assert.ok(Object.hasOwn(beforeSnapshot, c.id), `missing snapshot key ${c.id}`);
    const actual = normalizeFindings(scanText(c.text, { file: c.file }));
    assert.deepEqual(actual, beforeSnapshot[c.id], `mismatch for snapshot case ${c.id}`);
  }
});

test('scanPaths matches pre-optimization snapshot across all inputs', () => {
  const cases = buildSnapshotCases();
  const dir = mkdtempSync(join(tmpdir(), 'glyphguard-snap-'));
  try {
    for (const c of cases) {
      const target = join(dir, c.id, c.file);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, c.text, 'utf8');
      const pathRes = scanPaths([target]);
      assert.equal(pathRes.filesScanned, 1, `expected 1 scanned file for ${c.id}`);
      assert.deepEqual(
        normalizeFindings(pathRes.findings),
        beforeSnapshot[c.id],
        `scanPaths mismatch for ${c.id}`
      );

    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

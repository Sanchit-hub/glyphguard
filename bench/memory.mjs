#!/usr/bin/env node

import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = resolve(__dirname, '..', 'bin', 'glyphguard.js');

function buildBenchmarkMarkdown() {
  const bom = '\uFEFF';
  const familyEmoji = '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}';
  const techEmoji = '\u{1F469}\u{1F3FD}\u200D\u{1F4BB}';
  const heart = '\u2764\uFE0F';
  const englandFlag = '\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}';

  const sampleLines = [
    '## Section: Multilingual Documentation Overview',
    'This repository verifies markdown, source code, and agent instruction files in mixed-script environments.',
    '![Build](https://img.shields.io/badge/build-passing-brightgreen?style=flat-square) ![Docs](https://img.shields.io/badge/docs-ok-blue)',
    'من می\u200Cخواهم امروز صبح به کتاب\u200Cخانه بروم و کتاب\u200Cهای تازه را با دقت بخوانم و درباره برنامه\u200Cنویسی گفت\u200Cوگو کنم.',
    'आचार्य ने विद्यार्थियों को क्\u200Dषमा और सद्\u200Cभाव का महत्व समझाया और सभी कार्\u200Dयालय में कार्य करते हैं।',
    `Maintainers ${familyEmoji} ${techEmoji} ${heart} ${englandFlag} review pull requests daily across English, Persian, and Hindi.`,
    '- Automated checks validate links, formatting, badges, and Unicode normalization locally.',
    'هر روز بعد از کار به آن\u200Cجا می\u200Cروم، اما دوستانم هنوز به خانه\u200Cای که نزدیک باغ است نرسیده\u200Cاند.',
    '![License](https://img.shields.io/badge/license-MIT-green) ![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)',
    'विद्वान्\u200C लोग हमेशा अद्\u200Cभुत साहित्य और प्राचीन ज्ञान का सम्मान करते हैं तथा नई तकनीक सीखते हैं।'
  ];

  // ~30,000 lines, ~4.5 MB (must stay below DEFAULT_MAX_SIZE = 5,000,000 bytes)
  const targetLines = 30000;
  const lines = [`${bom}# Large Mixed-Script Benchmark Document`];
  for (let i = 1; i < targetLines; i++) {
    lines.push(sampleLines[i % sampleLines.length]);
  }
  return lines.join('\n') + '\n';
}

function runWithMacTime(filePath) {
  const t0 = performance.now();
  const res = spawnSync('/usr/bin/time', ['-l', process.execPath, CLI_PATH, '--fail-on-skip', filePath], {
    encoding: 'utf8'
  });
  const wallMs = performance.now() - t0;

  if (res.status !== 0) {
    throw new Error(`CLI failed with status ${res.status}: ${res.stderr}`);
  }
  if (!res.stdout.includes('Scanned 1 file(s), skipped 0 file(s)')) {
    throw new Error(`Expected 1 scanned file, got: ${res.stdout}`);
  }

  const maxRssMatch = res.stderr.match(/^\s*(\d+)\s+maximum resident set size/m);
  const footprintMatch = res.stderr.match(/^\s*(\d+)\s+peak memory footprint/m);
  const realMatch = res.stderr.match(/^\s*([\d.]+)\s+real\b/m);

  const peakRssBytes = maxRssMatch ? Number(maxRssMatch[1]) : null;
  const peakFootprintBytes = footprintMatch ? Number(footprintMatch[1]) : null;
  const timeRealSec = realMatch ? Number(realMatch[1]) : null;

  return {
    peakRssBytes,
    peakFootprintBytes,
    wallSec: timeRealSec ?? wallMs / 1000,
    wallMs
  };
}

function runWithResourceUsageWrapper(filePath) {
  const cliUrl = pathToFileURL(CLI_PATH).href;
  const wrapperCode = [
    'const cliUrl = process.argv[1];',
    'const target = process.argv[2];',
    'process.argv = [process.execPath, cliUrl, "--fail-on-skip", target];',
    'process.on("exit", () => {',
    '  process.stderr.write(`__MAX_RSS_KB__=${process.resourceUsage().maxRSS}\\n`);',
    '});',
    'await import(cliUrl);'
  ].join('\n');

  const t0 = performance.now();
  const res = spawnSync(
    process.execPath,
    ['--input-type=module', '-e', wrapperCode, cliUrl, filePath],
    { encoding: 'utf8' }
  );
  const wallMs = performance.now() - t0;

  if (res.status !== 0) {
    throw new Error(`CLI wrapper failed with status ${res.status}: ${res.stderr}`);
  }
  if (!res.stdout.includes('Scanned 1 file(s), skipped 0 file(s)')) {
    throw new Error(`Expected 1 scanned file, got: ${res.stdout}`);
  }

  const match = res.stderr.match(/__MAX_RSS_KB__=(\d+)/);
  const peakRssBytes = match ? Number(match[1]) * 1024 : null;

  return {
    peakRssBytes,
    peakFootprintBytes: null,
    wallSec: wallMs / 1000,
    wallMs
  };
}

function formatMB(bytes) {
  return (bytes / (1024 * 1024)).toFixed(2);
}

function main() {
  const dir = mkdtempSync(join(tmpdir(), 'glyphguard-bench-'));
  try {
    const filePath = join(dir, 'large-mixed.md');
    const content = buildBenchmarkMarkdown();
    writeFileSync(filePath, content, 'utf8');
    const sizeBytes = statSync(filePath).size;
    const lineCount = content.split('\n').length - 1;

    const runs = 3;
    const results = [];
    for (let i = 0; i < runs; i++) {
      const measurement = process.platform === 'darwin'
        ? runWithMacTime(filePath)
        : runWithResourceUsageWrapper(filePath);
      results.push(measurement);
    }

    const median = (vals) => {
      const sorted = [...vals].sort((a, b) => a - b);
      return sorted[Math.floor(sorted.length / 2)];
    };

    const rssList = results.map((r) => r.peakRssBytes).filter((v) => v !== null);
    const wallList = results.map((r) => r.wallMs);
    const medianRss = median(rssList);
    const medianWallMs = median(wallList);

    console.log(`File: ${formatMB(sizeBytes)} MB (${sizeBytes} bytes), ${lineCount} lines`);
    for (let i = 0; i < results.length; i++) {
      const r = results[i];
      const fp = r.peakFootprintBytes !== null ? `, footprint=${formatMB(r.peakFootprintBytes)} MB` : '';
      console.log(`Run ${i + 1}: peakRSS=${formatMB(r.peakRssBytes)} MB${fp}, wall=${(r.wallMs / 1000).toFixed(3)} s (${r.wallMs.toFixed(1)} ms)`);
    }
    console.log(`Median: peakRSS=${formatMB(medianRss)} MB, wall=${(medianWallMs / 1000).toFixed(3)} s (${medianWallMs.toFixed(1)} ms)`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

main();

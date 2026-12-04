import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/scan.js';
import { buildBenignCorpus, buildJoinerLanguageSamples, buildZwspLanguageSamples, encodeFlag } from './corpus.js';

test('benign corpus produces zero findings at any severity', () => {
  const { readme, normalJs, multilingual } = buildBenignCorpus();

  assert.deepEqual(scanText(readme, { file: 'README.md' }), []);
  assert.deepEqual(scanText(normalJs, { file: 'index.js' }), []);
  assert.deepEqual(scanText(multilingual, { file: 'multilingual.md' }), []);
});

test('individual benign samples produce zero findings', () => {
  const samples = [
    String.fromCodePoint(0x1F468, 0x200D, 0x1F469, 0x200D, 0x1F467),
    String.fromCodePoint(0x1F469, 0x200D, 0x1F4BB),
    encodeFlag('gbeng'),
    encodeFlag('gbsct'),
    encodeFlag('gbwls'),
    String.fromCodePoint(0x2764, 0xFE0F),
    String.fromCodePoint(0x0645, 0x06CC, 0x200C, 0x062E, 0x0648, 0x0627, 0x0647, 0x0645),
    String.fromCodePoint(0x0915, 0x094D, 0x200D, 0x0937),
    String.fromCodePoint(0x0D28, 0x0D4D, 0x200D, 0x0D31),
    `${String.fromCodePoint(0x2067, 0x0645, 0x0631, 0x062D, 0x0628, 0x0627, 0x2069)} ok`,
    `${String.fromCodePoint(0xFEFF)}const ok = true;`,
    'ภาษา\u{200B}ไทย'
  ];

  for (const sample of samples) {
    assert.deepEqual(scanText(sample, { file: 'sample.txt' }), []);
  }
});

test('multi-sentence natural prose in joiner-using scripts produces zero findings', () => {
  const languageSamples = buildJoinerLanguageSamples();
  for (const [lang, text] of Object.entries(languageSamples)) {
    assert.ok(
      text.includes('\u{200C}') || text.includes('\u{200D}'),
      `${lang} sample must contain natural joiners`
    );
    assert.deepEqual(scanText(text, { file: `${lang}.txt` }), [], `expected zero findings for ${lang}`);
  }
});

test('multi-sentence natural prose in ZWSP word-break scripts produces zero findings', () => {
  const zwspSamples = buildZwspLanguageSamples();
  for (const [lang, text] of Object.entries(zwspSamples)) {
    assert.ok(text.includes('\u{200B}'), `${lang} sample must contain natural ZWSP`);
    assert.deepEqual(scanText(text, { file: `${lang}-zwsp.txt` }), [], `expected zero findings for ${lang}`);
  }
});

test('E3: mixed Thai and Khmer benign prose stays clean', () => {
  const { thai, khmer } = buildZwspLanguageSamples();
  assert.ok(thai?.includes('\u200B') && khmer?.includes('\u200B'));
  assert.deepEqual(scanText(`${thai}\n${khmer}`, { file: 'mixed.txt' }), []);
});

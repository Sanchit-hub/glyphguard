# Changelog

All notable changes to GlyphGuard are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.1] - 2026-12-04

### Fixed
- `--changed` on Windows when the folder path uses short 8.3 names (such as `C:\\Users\\RUNNER~1`): paths are now compared with the native realpath.
- Line endings stay LF on Windows checkouts (`.gitattributes`).

## [1.0.0] - 2026-12-04

First public release.

### Added
- **Zero-setup start**: `glyphguard` with no path scans the current folder; `glyphguard --init` creates `.glyphguard.json` and a GitHub Actions workflow without overwriting existing files.
- **Config file** `.glyphguard.json` (`failOn`, `maxSize`, `exclude`, `rules`, `inlineIgnore`) with a JSON Schema for editor autocomplete, plus `--config` and `--no-config`. Invalid keys, levels or rule IDs stop with exit code 2.
- **`--exclude <glob>`** with gitignore-style patterns, and `--disable <ids>` to turn rules off.
- **Ignore comments** `glyphguard-ignore-line`, `glyphguard-ignore-next-line` and `glyphguard-ignore-file`, which must name rule IDs and can never hide high findings; `--no-inline-ignore` for untrusted content.
- **Standard input**: `glyphguard -` with `--stdin-filename`.
- **`--format github`**: inline pull request annotations; the GitHub Action now uses them, accepts `exclude` and `config` inputs, reads `fail-on` from the config file, and no longer fails when Code Scanning is unavailable.
- **Hardened output for GitHub Actions**: scan output is wrapped in `stop-commands` and legacy `##[` markers are neutralized, so file names and file contents cannot trigger workflow commands. The Action's `config` input accepts `none`.
- **`--list-rules`** (text or JSON), colored output with `--color`/`--no-color` and `NO_COLOR`/`FORCE_COLOR` support, and SARIF rule help links.
- **TypeScript types** and new library exports (`scanTextDetailed`, `loadConfigFile`, `normalizeConfig`, `compileGlob`, `RULES`).
- Documentation for rules, configuration and integrations (GitHub Actions, pre-commit, GitLab CI, Claude Code hook, library).
- **GG007 (`lookalike-letters`)**: Detect words mixing Latin letters with Cyrillic or Greek lookalike characters (high severity in URL hosts or domain-like tokens, medium in prose, with math/unit Greek symbol exemptions).
- **AI agent instruction file strictness**: Elevate GG010 and GG012 to high severity in agent instruction files (such as `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.github/copilot-instructions.md`, and rules directories), flag HTML comments longer than 200 characters as medium GG010, and attach `agentFile: true` to findings.
- **`--fail-on-skip`**: Exit `1` when files are skipped for exceeding `--max-size` or cannot be read, with explicit counts in both text and JSON output.
- **`--format sarif`**: Output SARIF 2.1.0 (`unicodeCodePoints` column kind, per-rule metadata, relative forward-slash URIs, and U+2028/U+2029 escaping). `--json` remains an alias for `--format json`.
- **`--fix`**: Safely rewrite files in place (temp file in same directory, preserving mode, atomic rename; never modifying symlinks, binary/skipped files, or exempt characters) to remove characters behind high/medium findings from GG001-GG006, then re-scan.
- **`--changed <git-ref>`**: Scan only files changed relative to a git ref plus untracked files inside the target repository.
- **CI integrations**: Added composite GitHub Action (`action.yml`) with SARIF upload support and `.pre-commit-hooks.yaml` (`id: glyphguard`).

### Changed
- **Han IVS detection fix (GG005)**: Validate contiguous Han ideographic variation selector (`U+E0100`-`U+E01EF`) regions for hidden printable ASCII payloads (high) while keeping benign Han IVS sequences clean.
- **Thai, Lao, Khmer, Myanmar word breaks**: single `U+200B` between letters of these scripts is exempt, with separate run and density checks.
- **Safer `--fix`**: refuses invalid UTF-8, symlinked paths and files outside the scan root; uses a no-overwrite swap so a concurrent save is never lost.
- **Memory reduction**: Single-pass line rule scanning and streaming `GG006` sliding window tracking, reducing peak RSS on the 4.5 MB mixed-script benchmark under 80 MB.

## Pre-release (internal, developed as "Tripwire")

### Added
- Initial zero-dependency offline scanner (`bin/glyphguard.js`, `src/scan.js`, `src/rules.js`) for Node.js 18+.
- Detection rules:
  - `GG001` (`hidden-tag-text`): Unicode tag characters outside valid RGI subdivision flag sequences.
  - `GG002` (`bidi-trojan`): Unbalanced bidirectional controls and balanced overrides.
  - `GG003` (`zero-width-payload`): Runs of 4+ consecutive invisible characters and 8+ scattered non-exempt invisible characters.
  - `GG004` (`invisible-char`): Non-exempt invisible and filler characters (exempting emoji ZWJ, leading BOM, and single script joiners).
  - `GG005` (`variation-selector-payload`): Variation selectors outside valid emoji contexts.
  - `GG006` (`joiner-anomaly`): Consecutive joiner runs and abnormal joiner density in joiner-using scripts.
  - `GG010` (`instruction-in-comment`), `GG011` (`instruction-phrase`), and `GG012` (`markdown-image-exfil`).
- CLI options `--json`, `--fail-on`, `--max-size`, `--help`, and `--version`.

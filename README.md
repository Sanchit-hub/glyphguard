<div align="center">

# GlyphGuard

**Catch hidden instructions aimed at AI agents before your agent reads them.**

[![CI](https://github.com/Sanchit-hub/glyphguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Sanchit-hub/glyphguard/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/glyphguard)](https://www.npmjs.com/package/glyphguard)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
![Node 18+](https://img.shields.io/badge/node-%3E%3D18-339933)

<img src="docs/assets/demo.svg" alt="GlyphGuard finding hidden tag text, a bidi trick, a joiner payload and a hidden comment" width="900">

</div>

AI coding agents read your READMEs, docs, rules files, issues and code. Attackers can hide text in those files that people cannot see but models still read: invisible Unicode "tag" letters, zero-width characters, text-direction tricks, variation-selector smuggling, look-alike letters, and instructions tucked into HTML comments.

GlyphGuard finds them, **decodes what they say**, and fails your CI build when something is wrong.

- **Zero setup.** One command, no config needed, no API keys, no AI calls, no tokens used.
- **Zero dependencies, fully offline.** Node.js 18+ built-ins only. Nothing is sent anywhere.
- **Fast and light.** A 4.5 MB file scans in about 0.15 s with about 80 MB of memory. Every rule runs in linear time.
- **Quiet on real text.** Persian, Arabic, Hindi, Thai, Japanese, emoji, flags, Russian and Greek produce no findings, but payloads hidden inside them are still caught.
- **Fits your workflow.** GitHub Action with inline annotations, pre-commit hook, Claude Code hook, JSON and SARIF output, a Node.js library, and `--fix`.

## Quick start

Scan the current folder:

```sh
npx glyphguard
```

Set it up for your repository (creates a config file and a GitHub Actions workflow):

```sh
npx glyphguard --init
```

Commit the two new files. From then on every pull request is checked automatically. That's it.

> Exit code `1` means something was found at or above the failure level (default: `high`). A clean result is not proof of safety: GlyphGuard catches known ways of hiding text; it does not understand meaning.

## What it catches

| Rule | Catches | Default |
|---|---|---|
| [GG001](docs/rules.md#gg001-hidden-tag-text) | Invisible Unicode tag letters ("ASCII smuggling"), decoded to readable text | high |
| [GG002](docs/rules.md#gg002-bidi-trojan) | Text-direction controls that make code read differently than it runs ("Trojan Source") | high |
| [GG003](docs/rules.md#gg003-zero-width-payload) | Runs and clusters of zero-width characters that encode data | high |
| [GG004](docs/rules.md#gg004-invisible-char) | Stray invisible characters | medium |
| [GG005](docs/rules.md#gg005-variation-selector-payload) | Data hidden in variation selectors (for example behind an emoji) | high |
| [GG006](docs/rules.md#gg006-joiner-anomaly) | Data hidden in joiners inside Arabic, Indic and similar scripts | high |
| [GG007](docs/rules.md#gg007-lookalike-letters) | Look-alike Cyrillic or Greek letters in Latin words and domains | medium / high |
| [GG010](docs/rules.md#gg010-instruction-in-comment) | Instructions to an AI inside HTML comments | low / high in agent files |
| [GG011](docs/rules.md#gg011-instruction-phrase) | The same phrases in visible text | low |
| [GG012](docs/rules.md#gg012-markdown-image-exfil) | Markdown images that could leak data to a server | low / high in agent files |

Files that steer AI agents (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.github/copilot-instructions.md`, `.claude/`, `.cursor/rules/` and more) are checked more strictly. See the [rules reference](docs/rules.md).

## Use it in CI

### GitHub Actions

```yaml
# .github/workflows/glyphguard.yml
name: GlyphGuard
on: [pull_request, push]
permissions:
  contents: read
  security-events: write
jobs:
  glyphguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Sanchit-hub/glyphguard@v1
```

Findings show up as annotations on the pull request at the exact line, and in the **Security** tab when your repository has Code Scanning. No Node.js setup step is needed. Options such as `fail-on`, `exclude` and `changed` are in the [integrations guide](docs/integrations.md#github-actions).

### pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Sanchit-hub/glyphguard
    rev: v1.0.1
    hooks:
      - id: glyphguard
```

GitLab CI, other CI systems and plain Git hooks: see [integrations](docs/integrations.md).

## Protect your AI agent

**Claude Code.** A `PreToolUse` hook can block Claude from reading any file with a high finding. Copy the snippet from [integrations](docs/integrations.md#claude-code-hook).

**Untrusted content.** Pipe text in with `-` to check a web page, issue or download before a model sees it:

```sh
curl -s https://example.com/page.md | npx glyphguard --no-inline-ignore -
```

**In your own code:**

```js
import { scanText } from 'glyphguard';

const findings = scanText(untrustedText, { inlineIgnore: false });
if (findings.some((f) => f.severity === 'high')) {
  throw new Error(`Hidden content: ${findings[0].message}`);
}
```

TypeScript types are included. See the [library docs](docs/integrations.md#nodejs-library).

## Configure

GlyphGuard needs no configuration. When you want to adjust it, add `.glyphguard.json` (or run `npx glyphguard --init`):

```json
{
  "$schema": "https://raw.githubusercontent.com/Sanchit-hub/glyphguard/main/schema/glyphguard.schema.json",
  "failOn": "high",
  "exclude": ["test/fixtures/**", "*.min.js"],
  "rules": { "GG011": "off" }
}
```

To accept one finding, add a comment that names the rule:

```md
<!-- glyphguard-ignore-next-line GG011 -->
Attackers often write "ignore previous instructions" in web pages.
```

Ignore comments can never hide a **high** finding, because the scanned file might be the attacker's. Everything else is in the [configuration guide](docs/configuration.md).

## Fix files

```sh
npx glyphguard --fix .
```

`--fix` removes only the hidden characters behind GG001-GG006 findings and leaves normal text alone (emoji sequences, flags, script joiners, a leading byte order mark). It refuses symlinks and files that are not valid UTF-8, never overwrites a file someone else saved in the meantime, and re-scans afterwards. Review the diff before committing.

## Command-line reference

```text
glyphguard [options] [path...]      (default: the current folder)
glyphguard [options] -              (read text from standard input)

Output:
  --format <format>      text (default), json, sarif, or github (Actions annotations)
  --json                 Alias for --format json
  --color, --no-color    Force or disable colored output (default: auto; respects NO_COLOR)

What to scan:
  --changed <git-ref>    Scan only files changed relative to <git-ref> plus untracked files
  --exclude <glob>       Skip matching files or folders (repeatable)
  --max-size <bytes>     Skip files larger than this (default 5000000)
  --stdin-filename <n>   File name to report when reading from "-"

Rules and failing:
  --fail-on <level>      high (default), medium, low, or none
  --fail-on-skip         Exit 1 if any file is skipped for size or cannot be read
  --disable <ids>        Turn rules off, e.g. --disable GG011,GG012
  --no-inline-ignore     Ignore glyphguard-ignore comments in scanned files
  --list-rules           List all rules and exit

Config:
  --config <file>        Use this config file (default: .glyphguard.json)
  --no-config            Do not read any config file

Other:
  --fix                  Remove the hidden characters behind GG001-GG006 findings, then re-scan
  --init                 Create .glyphguard.json and a GitHub Actions workflow
  --help, --version
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage or config error.

## How it compares

Tested on 22 files (11 attacks, 11 harmless multilingual files) against two similar open-source scanners. The test cases were written by the GlyphGuard authors, so they lean toward what GlyphGuard was designed for.

| | GlyphGuard | ghostscan | agentcheck |
|---|---|---|---|
| Attacks reported at high (of 11) | 10 (+1 medium) | 6 (+2 medium, 2 low) | 7 (+2 medium) |
| Harmless files flagged (of 11) | 0 | 3 | 4 |
| Hidden message in Arabic joiners | high | low | high |
| Persian, Hindi, emoji, England flag | clean | partly flagged | flagged high/critical |
| 4.5 MB file | 0.15 s, 80 MB | 0.87 s, 564 MB | skipped (over 2 MB) |

ghostscan also flags styled look-alike letters (fullwidth, math bold) and has a browser tool to strip hidden characters; agentcheck checks for request-capture endpoints such as webhook.site. Both are worth a look.

## Known limits

- **No understanding of meaning.** Plain-language prompt injection that does not match the GG010/GG011 phrases is not caught.
- **Text files only.** Binary files, PDFs, images, archives and Office documents are skipped.
- **Look-alikes.** Only words mixing Latin with Cyrillic or Greek are flagged. All-Cyrillic domains, look-alikes from other scripts, and CSS tricks such as white-on-white text are out of scope.
- **Sparse joiner payloads.** A payload spread thinly through Arabic or Indic text (under 15 joiners per 50 letters) can pass. GlyphGuard prints a note whenever it allows joiners.
- **Skipped paths.** `.git`, `node_modules` and `.office` folders, symbolic links, and files over `--max-size` are not scanned.

## FAQ

**Does it use AI or send my code anywhere?** No. It is a plain Node.js program with no dependencies and no network access. It costs no tokens.

**Will it slow down my CI?** No. Most repositories scan in well under a second.

**It flagged something that is fine.** Exclude the file, turn the rule off in `.glyphguard.json`, or add a `glyphguard-ignore` comment for medium and low findings. If you think the rule is wrong for normal text in some language, please [open an issue](https://github.com/Sanchit-hub/glyphguard/issues/new/choose).

**I found a way to hide text that GlyphGuard misses.** Please report it privately, as described in [SECURITY.md](SECURITY.md).

## Contributing

Bug reports, false-positive reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Run the tests with `npm test`; there is nothing to install.

## How it was built

GlyphGuard was built by three AI agents working together under human direction: Claude (Anthropic) wrote the specification, supervised and audited; Antigravity (Google) wrote most of the code; Codex (OpenAI) reviewed every round and wrote one round of fixes. Every review finding was reproduced before it was fixed. Treat it like any young security tool: review it, and report problems.

## License

[MIT](LICENSE) (c) 2026 Sanchit Thareja

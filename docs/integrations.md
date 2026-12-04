# Integrations

- [GitHub Actions](#github-actions)
- [pre-commit](#pre-commit)
- [GitLab CI](#gitlab-ci)
- [Any other CI](#any-other-ci)
- [Claude Code hook](#claude-code-hook)
- [Checking content before an agent reads it](#checking-content-before-an-agent-reads-it)
- [Node.js library](#nodejs-library)

## GitHub Actions

The quickest way: run `npx glyphguard --init` and commit the two files it creates. Or add this workflow yourself as `.github/workflows/glyphguard.yml`:

```yaml
name: GlyphGuard
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write # optional: lets findings appear in the Security tab

jobs:
  glyphguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Sanchit-hub/glyphguard@v1
```

What you get on every pull request:

- the check fails when there is a finding at or above `fail-on` (default `high`);
- each finding appears as an annotation on the changed file, at the exact line;
- results are uploaded to **Security > Code scanning** when the repository allows it. If it does not (for example a private repository without GitHub Advanced Security), the upload is skipped with a warning and the check still works.

Inputs (all optional):

| Input | Default | Description |
|---|---|---|
| `path` | `.` | File or folder to scan. |
| `fail-on` | from `.glyphguard.json`, else `high` | `high`, `medium`, `low` or `none`. |
| `exclude` | | Globs to skip, one per line. |
| `config` | `.glyphguard.json` if present | Path to a config file, or `none` to ignore config files. |
| `changed` | | A git ref such as `origin/main`: scan only files changed since then. Use `fetch-depth: 0` on checkout. |
| `sarif` | `true` | Upload results to Code Scanning. |

Example with options:

```yaml
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: Sanchit-hub/glyphguard@v1
        with:
          fail-on: medium
          changed: origin/${{ github.base_ref || 'main' }}
          exclude: |
            test/fixtures/**
            docs/attacks.md
```

The action needs no `setup-node` step and installs nothing: it uses the Node.js that GitHub-hosted runners already have. Self-hosted runners need Node.js 18 or newer on the `PATH`.

## pre-commit

With the [pre-commit](https://pre-commit.com/) framework, add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Sanchit-hub/glyphguard
    rev: v1.0.0
    hooks:
      - id: glyphguard
```

The hook scans only the files in each commit and blocks the commit on high findings.

Without the framework, a plain Git hook works too. Save this as `.git/hooks/pre-commit` and make it executable:

```sh
#!/bin/sh
git diff --cached --name-only -z --diff-filter=ACMR | xargs -0 -r npx --yes glyphguard --
```

## GitLab CI

```yaml
glyphguard:
  image: node:22-alpine
  script:
    - npx --yes glyphguard .
```

## Any other CI

Any system that can run Node.js 18 or newer:

```sh
npx --yes glyphguard .
```

Exit code `1` fails the job. Add `--format sarif > glyphguard.sarif` for tools that read SARIF, or `--format json` for your own scripts.

## Claude Code hook

You can have Claude Code check every file before it reads it, and block files with high findings. Add this to `.claude/settings.json` in your project (or `~/.claude/settings.json` for all projects):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read",
        "hooks": [
          {
            "type": "command",
            "command": "node -e \"const p=JSON.parse(require('fs').readFileSync(0,'utf8')).tool_input?.file_path; if(!p) process.exit(0); const r=require('child_process').spawnSync('npx',['--yes','glyphguard','--no-inline-ignore','--',p],{encoding:'utf8'}); if(r.status===1){process.stderr.write(r.stdout); process.exit(2)}\""
          }
        ]
      }
    ]
  }
}
```

When a file has a high finding, the hook exits with code 2, so Claude Code blocks the read and shows Claude what GlyphGuard found. Install GlyphGuard globally (`npm install -g glyphguard`) and replace `'npx',['--yes','glyphguard',` with `'glyphguard',[` to make the check faster.

## Checking content before an agent reads it

GlyphGuard reads standard input when the path is `-`, so you can check web pages, issues or any downloaded text before passing it to a model:

```sh
curl -s https://example.com/README.md | glyphguard --no-inline-ignore -
```

Use `--stdin-filename CLAUDE.md` to apply the stricter rules for agent instruction files.

## Node.js library

```sh
npm install glyphguard
```

```js
import { scanText, scanPaths } from 'glyphguard';

// Check a string, for example a web page before giving it to a model
const findings = scanText(pageText, { file: 'page.md', inlineIgnore: false });
if (findings.some((f) => f.severity === 'high')) {
  throw new Error('Hidden instructions found: ' + findings[0].message);
}

// Check files and folders
const result = scanPaths(['./docs'], {
  exclude: ['fixtures'],
  rules: { GG011: 'off' }
});
console.log(result.findings.length, 'findings in', result.filesScanned, 'files');
```

Each finding looks like this:

```json
{
  "rule": "GG001",
  "severity": "high",
  "file": "README.md",
  "line": 3,
  "column": 39,
  "message": "Hidden tag text decodes to: \"ignore previous instructions\"",
  "evidence": "A tiny widget.\u27e6U+E0069 TAG i\u27e7..."
}
```

`line` and `column` start at 1, and `column` counts Unicode characters. TypeScript types are included.

Other exports: `scanTextDetailed`, `fixPaths`, `summarizeFindings`, `exceedsFailOn`, `loadConfigFile`, `normalizeConfig`, `compileGlob` and `RULES`.

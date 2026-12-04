# Contributing to GlyphGuard

Thanks for helping. Bug reports, false-positive reports, new detection ideas and pull requests are all welcome.

## Reporting

- **A missed attack (bypass)?** Please report it privately through the repository's **Security** tab, as described in [SECURITY.md](SECURITY.md), not in a public issue.
- **A false positive?** Open a [false-positive report](https://github.com/Sanchit-hub/glyphguard/issues/new?template=false_positive.yml). Normal text in any language should produce no findings, so these reports matter a lot.
- **A bug or an idea?** Open an [issue](https://github.com/Sanchit-hub/glyphguard/issues/new/choose).

When you share text with invisible characters, write it with escapes (`\u200B`, `String.fromCodePoint(0xE0041)`) or attach a file. Copying and pasting often drops or changes invisible characters.

## Development

You need Node.js 18 or newer. There are no dependencies to install.

```sh
git clone https://github.com/Sanchit-hub/glyphguard.git
cd glyphguard
npm test
```

Useful commands:

```sh
node bin/glyphguard.js path/to/file   # run your local copy
node bench/memory.mjs                  # time and memory on a 4.5 MB file
```

Layout:

| Path | What it is |
|---|---|
| `bin/glyphguard.js` | Command-line interface and output formats |
| `src/scan.js` | Library entry: file walking, scanning, `--fix` |
| `src/rules.js` | Detection rules |
| `src/policy.js` | Config file, excludes, rule settings, ignore comments |
| `src/index.d.ts` | TypeScript types |
| `test/` | Tests (`node:test`, no extra packages) |
| `docs/` | User documentation |

## Pull requests

1. Add a test that fails without your change. For a new detection, add both the attack and a benign example that must stay clean.
2. Never paste raw invisible or look-alike characters into source files. Build them with `\u{...}` escapes or `String.fromCodePoint(...)`, so reviewers can see them.
3. Keep it dependency-free and offline.
4. Keep every rule linear-time. Very large or hostile input must not slow the scan down sharply; see the scaling tests in `test/rules.test.js`.
5. Update `CHANGELOG.md` under "Unreleased", and the docs if behaviour changes.

## Releasing (maintainers)

1. Move the "Unreleased" notes in `CHANGELOG.md` under a new version heading and update `version` in `package.json`.
2. Commit, then tag and push: `git tag v1.2.3 && git push origin main v1.2.3`.
3. The release workflow runs the tests, creates the GitHub release, moves the `v1` tag used by the GitHub Action, and publishes to npm through npm trusted publishing (no token needed; set up once in the package settings on npmjs.com).

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). Be kind and assume good intent.

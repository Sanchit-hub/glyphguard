# Configuration

GlyphGuard works with no configuration. When you need to adjust it, use a config file, command-line flags, or comments in a file.

Settings are applied in this order, later ones winning: built-in defaults, then the config file, then command-line flags.

## The config file

GlyphGuard reads `.glyphguard.json` from the folder you run it in. `glyphguard --init` creates one for you.

```json
{
  "$schema": "https://raw.githubusercontent.com/Sanchit-hub/glyphguard/main/schema/glyphguard.schema.json",
  "failOn": "high",
  "maxSize": 5000000,
  "exclude": ["test/fixtures/**", "*.min.js", "vendor"],
  "rules": {
    "GG011": "off",
    "GG007": "high"
  },
  "inlineIgnore": true
}
```

| Key | Values | Default | Meaning |
|---|---|---|---|
| `failOn` | `high`, `medium`, `low`, `none` | `high` | Exit with code 1 when a finding is at or above this severity. |
| `maxSize` | bytes | `5000000` | Skip larger files (they are reported as skipped). |
| `exclude` | list of globs | `[]` | Files or folders to skip. See [Exclude patterns](#exclude-patterns). |
| `rules` | `{ "GGxxx": "off" \| "low" \| "medium" \| "high" }` | `{}` | Turn a rule off or change its severity. |
| `inlineIgnore` | `true`, `false` | `true` | Whether `glyphguard-ignore` comments in scanned files are honoured. |

The `$schema` line gives you autocomplete and validation in VS Code and other editors. Unknown keys, unknown rule IDs and invalid values stop GlyphGuard with exit code 2, so typos never silently weaken a scan.

Use another file with `--config path/to/file.json`, or ignore config files with `--no-config`.

> In CI, a pull request that edits `.glyphguard.json` is checked with its own edited settings. Review changes to this file like code, for example by listing it in `CODEOWNERS`, or set `config: none` on the GitHub Action to ignore it.

## Exclude patterns

Patterns work like `.gitignore`:

| Pattern | Matches |
|---|---|
| `vendor` | any file or folder named `vendor`, at any depth, and everything inside it |
| `*.min.js` | any file ending in `.min.js`, at any depth |
| `test/fixtures/**` | everything under `test/fixtures` at the top of the scan |
| `/build` | `build` at the top of the scan only |
| `**/generated/*.md` | `.md` files directly inside any `generated` folder |

`*` matches within one folder name, `?` matches one character, `**` matches any number of folders. Patterns are matched against paths relative to the folder being scanned, using forward slashes on every platform.

GlyphGuard always skips `.git`, `node_modules` and `.office` folders, binary files, and symbolic links.

From the command line, `--exclude` can be repeated:

```sh
glyphguard --exclude "test/fixtures/**" --exclude "*.snap" .
```

## Turning rules off

For one run:

```sh
glyphguard --disable GG011,GG012 .
```

For the project, in `.glyphguard.json`:

```json
{ "rules": { "GG011": "off" } }
```

You can also raise a rule, for example `"GG007": "high"` to fail CI on any look-alike letters.

## Ignore comments in files

To accept a specific finding, put a comment in the file. Each comment must name the rules it applies to.

```md
<!-- glyphguard-ignore-next-line GG011 -->
Attackers often write "ignore previous instructions" in web pages.
```

```js
const WORD_JOINER = '<U+2060>'; // glyphguard-ignore-line GG004
```

```md
<!-- glyphguard-ignore-file GG011, GG010 -->
```

| Comment | Applies to |
|---|---|
| `glyphguard-ignore-line GGxxx` | the line the comment is on |
| `glyphguard-ignore-next-line GGxxx` | the next line |
| `glyphguard-ignore-file GGxxx` | the whole file |

Any comment style works (`<!-- -->`, `//`, `#`, `/* */`), because GlyphGuard looks for the text itself.

**Ignore comments can never hide a high finding.** The file being scanned might be the attacker's, and an attacker could add an ignore comment next to their payload. To accept a high finding, exclude the file or change the rule in `.glyphguard.json`, which is part of your own repository and goes through review.

Hidden findings are counted in the summary (`Note: 2 finding(s) hidden by glyphguard-ignore comments`). For untrusted content, use `--no-inline-ignore` or `"inlineIgnore": false` so that no comment in a scanned file can hide anything.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No finding at or above `failOn`. |
| `1` | At least one finding at or above `failOn`, or a skipped file with `--fail-on-skip`. |
| `2` | Usage error, invalid config, or a path that cannot be read. |

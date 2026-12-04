# Security policy

GlyphGuard is a security tool, so a missed hidden payload (a bypass) or a crash or slowdown on crafted input counts as a vulnerability.

## Reporting

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for an unfixed bypass.

Include the smallest input that reproduces the problem (build it with `String.fromCodePoint(...)` or `\u{...}` escapes so invisible characters survive copying), the command you ran, and what you expected.

## What to expect

This is a small project maintained in spare time. Reports are acknowledged as soon as possible, fixes are released with a regression test, and reporters are credited unless they ask not to be.

## Scope and known limits

The README's "Known limits" section lists gaps that are already documented, such as sparse joiner encoding below natural text density and paraphrased plain-language injections. New ways around those limits are still welcome.

## Supported versions

Security fixes are released for the latest 1.x version. Please upgrade before reporting.

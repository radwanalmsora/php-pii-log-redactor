# Security Policy

## Supported versions

Security fixes are provided for the latest minor release of the latest major version.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through GitHub:
<https://github.com/radwanalmsora/php-pii-log-redactor/security/advisories/new>

Please include a description of the problem, a minimal reproduction using **fake** data, and the affected versions.
You can expect an acknowledgement within a few days, and a fix or a mitigation plan as soon as it is practical.

## What counts as a vulnerability here

- Input that makes the library hang, exhaust memory or crash (for example, a regular expression with catastrophic backtracking).
- A way to make a well-known, documented data format bypass redaction.
- Redaction output that leaks more of a value than the chosen masking strategy promises.

A kind of data that the library does not claim to detect (see "Limitations" in the README) is a feature request, not a vulnerability.

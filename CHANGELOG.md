# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-21

### Added

- `Redactor` with an immutable, fluent configuration API and `findings()` for debugging.
- Detectors: e-mail, payment cards (Luhn + network check), IBAN (mod-97), phone numbers,
  JWT, `Authorization` headers, well-known API keys, PEM private keys and
  `key=value` secrets. Opt-in detectors for IP addresses and US SSNs.
- `RegexDetector` and `AbstractRegexDetector` for custom detectors.
- Masking strategies: `FullMask`, `PartialMask` and `HashMask` (keyed HMAC).
- Key-based redaction with snake_case normalisation and wildcards.
- Allow list, exception sanitising and a recursion depth limit.
- Monolog 3 `PiiRedactingProcessor` and PSR-3 `RedactingLogger` decorator.
- Test suite, PHPStan level 9, PHP-CS-Fixer and GitHub Actions CI (PHP 8.1 - 8.4).

[Unreleased]: https://github.com/radwanalmsora/php-pii-log-redactor/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/radwanalmsora/php-pii-log-redactor/releases/tag/v1.0.0

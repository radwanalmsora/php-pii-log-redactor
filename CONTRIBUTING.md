# Contributing

Thanks for your interest in improving PHP PII Log Redactor!

## Getting started

```bash
git clone https://github.com/radwanalmsora/php-pii-log-redactor.git
cd php-pii-log-redactor
composer install
composer check   # code style + PHPStan + tests
```

## Guidelines

- **Never use real personal data or real credentials** in code, tests, issues or pull requests.
  Credential-like fixtures belong in `tests/Support/Fakes.php`, where they are assembled at runtime so that secret scanners do not flag the repository.
- **Every new or changed detector needs tests for both directions:** values that must be redacted *and* look-alikes that must be left alone.
  False positives matter as much as misses.
- Prefer validation (checksums, strict formats, recognisable prefixes) over broad patterns.
- Keep patterns linear: avoid nested quantifiers and unbounded repetition that can backtrack catastrophically.
- Keep the public API small and immutable; add new behaviour behind a `with*()` method or a new class.
- Code style is enforced by PHP-CS-Fixer (`composer cs-fix`) and static analysis by PHPStan level 9.
- Update `CHANGELOG.md` under **Unreleased** and the README when behaviour changes.

## Adding a detector

1. Create a class in `src/Detector/` that extends `AbstractRegexDetector` (or implements `DetectorInterface`).
2. Add positive and negative cases to `tests/Detector/DetectorTest.php`.
3. Decide whether it should be on by default. Anything prone to false positives should be opt-in.
4. Document it in the README table.

## Pull requests

Fork the repository, create a branch, make your change with tests, run `composer check`, and open a pull request using the template.
By contributing you agree that your contribution is licensed under the MIT License.

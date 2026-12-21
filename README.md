# PHP PII Log Redactor

[![CI](https://github.com/radwanalmsora/php-pii-log-redactor/actions/workflows/ci.yml/badge.svg)](https://github.com/radwanalmsora/php-pii-log-redactor/actions/workflows/ci.yml)
[![Latest Version](https://img.shields.io/packagist/v/radwanalmsora/php-pii-log-redactor.svg)](https://packagist.org/packages/radwanalmsora/php-pii-log-redactor)
[![PHP Version](https://img.shields.io/packagist/php-v/radwanalmsora/php-pii-log-redactor.svg)](https://packagist.org/packages/radwanalmsora/php-pii-log-redactor)
[![Total Downloads](https://img.shields.io/packagist/dt/radwanalmsora/php-pii-log-redactor.svg)](https://packagist.org/packages/radwanalmsora/php-pii-log-redactor)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Automatically redact sensitive data from your PHP logs before they are written.**

A framework-agnostic [PSR-3](https://www.php-fig.org/psr/psr-3/) and [Monolog](https://github.com/Seldaek/monolog) toolkit that finds e-mail addresses, payment card numbers, phone numbers, IBANs, JWTs, API keys, private keys, `Authorization` headers and `password=...` style secrets in log messages and context, and replaces them with safe placeholders.

```text
Before:  Payment failed for jane@example.com, card 4111 1111 1111 1111
After:   Payment failed for [REDACTED:email], card [REDACTED:credit_card]
```

Logs are copied to files, log aggregators, error trackers and third-party SaaS tools, and they live for months. One careless `$logger->info('...', $request->all())` can put passwords, card numbers or customer e-mails in all of them. This library is a safety net that sits **between your code and your log handlers**, so that data never reaches them.

## Features

- **Drop-in Monolog 3 processor** and a **PSR-3 decorator** that wraps any PSR-3 logger.
- **Validated detection, not just regexes.** Card numbers must pass the Luhn checksum and match a real card network; IBANs must pass the mod-97 check. Fewer false positives on order numbers and timestamps.
- **Redacts the message, the context (recursively) and Monolog's `extra`**, including numbers that look like cards and exception messages.
- **Key-based redaction.** `password`, `accessToken`, `X-Api-Key`, `*_secret`, ... are replaced wholesale no matter what they contain (camelCase, snake_case and kebab-case all match).
- **Three masking strategies:** full (`[REDACTED:email]`), partial (`**** **** **** 1111`) and keyed-hash (`[REDACTED:email#3f9a1c2b7d4e]`) so you can still correlate events without exposing the value.
- **Extensible:** write your own detector in one line with `RegexDetector`, or implement `DetectorInterface`.
- **Immutable, configurable, dependency-light:** requires only `psr/log`. Fully typed, PHPStan level 9, CI on PHP 8.1 - 8.4.
- Handles non-ASCII text and invalid UTF-8 without errors, and is tested against pathological inputs.

## Requirements

- PHP 8.1 or higher
- `psr/log` ^2.0 or ^3.0 (installed automatically)
- `monolog/monolog` ^3.0 (only if you use the Monolog processor)

## Installation

```bash
composer require radwanalmsora/php-pii-log-redactor
```

## Quick start

### With Monolog

```php
use Monolog\Handler\StreamHandler;
use Monolog\Logger;
use Radwanalmsora\PiiLogRedactor\Monolog\PiiRedactingProcessor;

$logger = new Logger('app', [new StreamHandler('php://stdout')]);

// Register it FIRST so that it runs LAST (see the note below).
$logger->pushProcessor(new PiiRedactingProcessor());

$logger->info('Signup by jane@example.com', [
    'card'     => '4111 1111 1111 1111',
    'password' => 'hunter2',
]);
```

Output (JSON formatter):

```text
{"message":"Signup by [REDACTED:email]","context":{"card":"[REDACTED:credit_card]","password":"[REDACTED]"},"level":200,...}
```

> **Processor order matters.** Monolog runs processors in *reverse* order of registration. Push `PiiRedactingProcessor` **first** so it runs **last**, after processors such as `WebProcessor` or `IntrospectionProcessor` have added their own data. Alternatively, attach it to a handler (`$handler->pushProcessor(...)`): handler processors always run after logger processors.

### With any PSR-3 logger

```php
use Radwanalmsora\PiiLogRedactor\Psr3\RedactingLogger;

$logger = new RedactingLogger($yourPsr3Logger);

$logger->warning('Login failed for jane@example.com', ['token' => 'abc']);
// WARNING: Login failed for [REDACTED:email] {"token":"[REDACTED]"}
```

### Standalone

```php
use Radwanalmsora\PiiLogRedactor\Redactor;

$redactor = Redactor::createDefault();

$redactor->redactString('GET /callback?access_token=abc123xyz&state=ok');
// GET /callback?access_token=[REDACTED:secret]&state=ok

$redactor->redactContext(['user' => ['email' => 'jane@example.com', 'password' => 'hunter2']]);
// ['user' => ['email' => '[REDACTED:email]', 'password' => '[REDACTED]']]
```

Runnable versions of these snippets live in [`examples/`](examples).

## Framework integration

### Laravel

Add a [`tap`](https://laravel.com/docs/logging#customizing-monolog-for-channels) to the channel(s) you use in `config/logging.php`:

```php
'daily' => [
    'driver' => 'daily',
    'path'   => storage_path('logs/laravel.log'),
    'tap'    => [App\Logging\RedactPii::class],
],
```

```php
// app/Logging/RedactPii.php
namespace App\Logging;

use Monolog\Handler\ProcessableHandlerInterface;
use Radwanalmsora\PiiLogRedactor\Monolog\PiiRedactingProcessor;

final class RedactPii
{
    public function __invoke($logger): void
    {
        foreach ($logger->getHandlers() as $handler) {
            if ($handler instanceof ProcessableHandlerInterface) {
                $handler->pushProcessor(new PiiRedactingProcessor());
            }
        }
    }
}
```

If you use the `stack` channel, add the `tap` to each underlying channel.

### Symfony

With MonologBundle 3, register the processor as a service tagged `monolog.processor`:

```yaml
# config/services.yaml
services:
    Radwanalmsora\PiiLogRedactor\Monolog\PiiRedactingProcessor:
        tags: ['monolog.processor']
```

To customise the `Redactor`, build it in a factory service and pass it as the first constructor argument.

## What is detected

| Type (placeholder) | Detects | Validation / notes | Default |
|---|---|---|:---:|
| `email` | E-mail addresses | ASCII local part and domain | yes |
| `credit_card` | Visa, Mastercard, Amex, Discover, Diners, JCB, UnionPay, Maestro | Luhn checksum **and** network prefix/length | yes |
| `iban` | International bank account numbers | ISO 13616 mod-97 checksum | yes |
| `phone` | International numbers (`+` and 8-15 digits) and North American formats with separators | Bare national numbers are *not* guessed; add a [custom detector](#custom-detectors) | yes |
| `jwt` | JSON Web Tokens | `header.payload.signature` shape | yes |
| `authorization` | `Bearer <token>` and `Authorization: Basic/Digest/Token ...` | Only the credential is masked; the scheme stays readable | yes |
| `api_key` | AWS, GitHub, GitLab, Stripe, Slack, Google, SendGrid, npm, Shopify, OpenAI/Anthropic-style keys | Recognisable prefixes and lengths | yes |
| `private_key` | PEM private key blocks (including truncated ones) | | yes |
| `secret` | `password=`, `token:`, `"api_key":"..."`, `?access_token=...` in free text, URLs and JSON | Only the value is masked; the key stays readable | yes |
| `ip_address` | IPv4 and IPv6 | Validated; optional exclusion of private/reserved ranges | opt-in |
| `us_ssn` | US Social Security Numbers (`123-45-6789`) | Invalid ranges excluded | opt-in |

IP addresses are opt-in because they are also essential for debugging. Enable them like this:

```php
use Radwanalmsora\PiiLogRedactor\Detector\IpAddressDetector;
use Radwanalmsora\PiiLogRedactor\Detector\UsSsnDetector;

$redactor = Redactor::createDefault()->withAddedDetectors(
    new IpAddressDetector(includePrivateRanges: false), // keep 10.x / 192.168.x / 127.x readable
    new UsSsnDetector(),
);
```

To choose exactly which detectors run, build the redactor yourself:

```php
$redactor = new Redactor([new EmailDetector(), new CreditCardDetector()]);
```

## Masking strategies

Pass a strategy with `withStrategy()`.

```php
use Radwanalmsora\PiiLogRedactor\Masking\{FullMask, PartialMask, HashMask};

$redactor = Redactor::createDefault()->withStrategy(new PartialMask());
```

| Strategy | Result | Use it when |
|---|---|---|
| `FullMask` (default) | `[REDACTED:email]` | You want nothing about the value to survive. Customise with `new FullMask('***')`; `{type}` is replaced by the detector type. |
| `PartialMask` | `j***@example.com`, `**** **** **** 1111`, `203.0.*.*` | Support teams need to recognise a value without seeing it. Tokens, keys and secrets are always fully masked. |
| `HashMask` | `[REDACTED:email#3f9a1c2b7d4e]` | You want to follow one user or card across log lines (same value, same placeholder) without revealing it. |

`HashMask` uses an HMAC with a secret key you provide, after normalising the value (`Jane@Example.com` and `jane@example.com` hash identically, and so do `4111 1111 1111 1111` and `4111-1111-1111-1111`):

```php
$redactor = Redactor::createDefault()->withStrategy(new HashMask(secret: getenv('LOG_PII_KEY')));
```

Keep the key secret and store it outside the logs. For low-entropy values (such as short phone numbers) anyone holding the key can confirm a guess.

Implement `MaskingStrategyInterface` to build your own.

## Sensitive keys

Some data cannot be recognised by its shape (`'password' => 'correct horse'`). Values stored under sensitive **keys** in the context (or Monolog `extra`) are replaced entirely, at any depth, with `[REDACTED]`:

```php
$redactor->redactContext(['userPassword' => 'x', 'X-Api-Key' => 'y', 'name' => 'Jane']);
// ['userPassword' => '[REDACTED]', 'X-Api-Key' => '[REDACTED]', 'name' => 'Jane']
```

Keys are normalised to snake_case before comparison, so `accessToken`, `Access-Token` and `ACCESS_TOKEN` are the same key. The defaults are in `Redactor::DEFAULT_SENSITIVE_KEYS` (`password`, `token`, `secret`, `authorization`, `cookie`, `cvv`, `ssn`, `*_password`, `*_token`, ...). A `*` is a wildcard.

```php
$redactor = $redactor->withAddedSensitiveKeys('national_id', 'internal_*'); // add to the defaults
$redactor = $redactor->withSensitiveKeys(['only_this']);                    // replace the defaults
```

A `null` value under a sensitive key stays `null`. Keys that merely *contain* a sensitive word (`tokenizer`, `passenger`) are not touched.

## Allow list

Keep values that are known to be safe, for example a public support address or a documented test card:

```php
$redactor = Redactor::createDefault()->withAllowList(['support@example.com', '4242424242424242']);
```

Matching is exact and case-insensitive.

## Exceptions

Exception messages often contain user data (`No account for jane@example.com`). By default, any `Throwable` found in the context is replaced by a plain array with the redacted `message` and `trace` (plus `class`, `code`, `file`, `line` and the `previous` chain):

```json
"exception": {"class":"RuntimeException","message":"No account for [REDACTED:email]","code":0,"file":"...","line":24,"trace":"#0 {main}"}
```

To log the original exception object instead, call `->withThrowableSanitizing(false)` (you are then responsible for what the exception contains).

## Custom detectors

For a quick one, use `RegexDetector` with an optional validation callback. The type must be lowercase letters, digits or underscores; it appears in the placeholder.

```php
use Radwanalmsora\PiiLogRedactor\Detector\RegexDetector;

// Yemeni mobile numbers: 70/71/73/77/78 followed by 7 digits.
$redactor = Redactor::createDefault()->withAddedDetectors(
    new RegexDetector('mobile', '/(?<!\d)7[01378]\d{7}(?!\d)/'),
);

$redactor->redactString('call 777123456');
// call [REDACTED:mobile]
```

For more control, extend `AbstractRegexDetector` (override `patterns()` and, optionally, `accept()` for checksums) or implement `DetectorInterface` yourself and return `Finding` objects.

> Tip: patterns may use `\K` to report only part of a match, which is how the `secret` and `authorization` detectors keep the key or the scheme readable.

## How overlaps are resolved

When several detectors match overlapping text, the **longest** match wins; on a tie the **earliest** wins, then the detector registered **first**. For example, a private key block that contains an e-mail address is redacted as one `private_key`, and a JWT sent as `Bearer <jwt>` is reported as `authorization`.

## API overview

| Method | Description |
|---|---|
| `Redactor::createDefault()` | Redactor with the default detectors. |
| `redactString(string): string` | Redact one string. |
| `redactContext(array): array` | Redact an array recursively (keys, strings, numbers, exceptions). |
| `redact(mixed): mixed` | Redact any value. Objects other than exceptions are returned unchanged. |
| `findings(string): array` | List what would be redacted, without changing the text. Handy for debugging and tests. |
| `withDetectors()` / `withAddedDetectors()` | Replace / extend the detectors. |
| `withStrategy()` | Choose the masking strategy. |
| `withSensitiveKeys()` / `withAddedSensitiveKeys()` | Replace / extend the sensitive key list. |
| `withAllowList()` | Values that are never redacted. |
| `withThrowableSanitizing()` | Toggle exception sanitising (default: on). |
| `withMaxDepth()` | Maximum array depth (default 10); deeper levels become `[REDACTED:max_depth]`. |

`Redactor` is immutable: every `with*()` method returns a modified copy, so one instance is safe to share.

## Limitations (please read)

This library is a **safety net, not a guarantee**. It is heuristic: it recognises data by its *shape*, so it cannot find every piece of personal data.

- **Names, postal addresses, free-text notes and similar data are not detected.** Avoid logging them, or add a custom detector or a sensitive key.
- Only **ASCII** e-mail addresses are detected.
- Phone numbers are recognised in international (`+...`) and North American formats; other national formats need a custom detector.
- The `secret` detector can redact harmless text that merely looks like `token: value`. It errs on the side of redacting.
- Other objects in the context (anything that is not a string, number, array or exception) are **not** inspected. If you log an object, convert it to an array first or make sure it does not expose sensitive data.
- Array **keys** are not redacted, only values.
- Redaction happens when the log record is processed. Data written by other means (`error_log()`, `var_dump`, a web server access log) is out of scope.
- It helps with privacy and security obligations (GDPR, PCI DSS, HIPAA...) but does not make you compliant by itself. Prevention, such as not logging sensitive data in the first place, is always better than redaction.

Found something that slipped through, or something that was redacted by mistake? Please [open an issue](https://github.com/radwanalmsora/php-pii-log-redactor/issues/new/choose) with a *fake* value of the same shape.

## Development

```bash
git clone https://github.com/radwanalmsora/php-pii-log-redactor.git
cd php-pii-log-redactor
composer install

composer test      # PHPUnit
composer analyse   # PHPStan (level 9)
composer cs        # code style check (composer cs-fix to fix)
composer check     # all of the above
```

Test fixtures that look like credentials are assembled at runtime in `tests/Support/Fakes.php`, so the repository never contains strings that secret scanners would flag.

## Versioning

This project follows [Semantic Versioning](https://semver.org/). See the [CHANGELOG](CHANGELOG.md) for release notes. Adding a new default detector can change what gets redacted, so it is announced in the changelog.

## Security

Please do not report security issues in public issues. See [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Released under the [MIT License](LICENSE).

<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor;

use InvalidArgumentException;
use Radwanalmsora\PiiLogRedactor\Detector\ApiKeyDetector;
use Radwanalmsora\PiiLogRedactor\Detector\AuthorizationHeaderDetector;
use Radwanalmsora\PiiLogRedactor\Detector\CreditCardDetector;
use Radwanalmsora\PiiLogRedactor\Detector\DetectorInterface;
use Radwanalmsora\PiiLogRedactor\Detector\EmailDetector;
use Radwanalmsora\PiiLogRedactor\Detector\IbanDetector;
use Radwanalmsora\PiiLogRedactor\Detector\JwtDetector;
use Radwanalmsora\PiiLogRedactor\Detector\KeyValueSecretDetector;
use Radwanalmsora\PiiLogRedactor\Detector\PhoneDetector;
use Radwanalmsora\PiiLogRedactor\Detector\PrivateKeyDetector;
use Radwanalmsora\PiiLogRedactor\Masking\FullMask;
use Radwanalmsora\PiiLogRedactor\Masking\MaskingStrategyInterface;
use Throwable;

/**
 * Finds and masks sensitive data in strings and (nested) arrays.
 *
 * Instances are immutable: every with*() method returns a modified copy.
 */
final class Redactor
{
    /**
     * Context/extra keys whose values are always replaced, whatever they contain.
     * Keys are compared in snake_case ("accessToken" and "Access-Token" both
     * become "access_token"). A "*" is a wildcard.
     */
    public const DEFAULT_SENSITIVE_KEYS = [
        'password', 'passwd', 'pwd', 'secret', 'token',
        'api_key', 'apikey', 'access_token', 'refresh_token', 'id_token', 'auth_token',
        'authorization', 'proxy_authorization', 'cookie', 'set_cookie',
        'session_id', 'sessionid', 'phpsessid',
        'client_secret', 'private_key', 'secret_key',
        'card_number', 'cardnumber', 'cc_number', 'cvv', 'cvv2', 'cvc', 'pin', 'otp', 'ssn',
        '*_password', '*_passwd', '*_secret', '*_token', '*_api_key', '*_apikey', '*_secret_key', '*_private_key',
    ];

    private const MAX_DEPTH_PLACEHOLDER = '[REDACTED:max_depth]';

    /** @var list<DetectorInterface> */
    private array $detectors;

    /** @var array<string, true> */
    private array $exactKeys = [];

    /** @var list<string> */
    private array $globKeys = [];

    /** @var array<string, true> */
    private array $allowed = [];

    /**
     * @param iterable<DetectorInterface> $detectors
     * @param list<string>                $sensitiveKeys
     * @param list<string>                $allowList        exact values (case-insensitive) that must never be redacted
     */
    public function __construct(
        iterable $detectors = [],
        private MaskingStrategyInterface $strategy = new FullMask(),
        array $sensitiveKeys = self::DEFAULT_SENSITIVE_KEYS,
        private string $sensitiveKeyPlaceholder = '[REDACTED]',
        array $allowList = [],
        private bool $sanitizeThrowables = true,
        private int $maxDepth = 10,
    ) {
        if ($maxDepth < 1) {
            throw new InvalidArgumentException('maxDepth must be at least 1.');
        }

        $this->detectors = [];
        foreach ($detectors as $detector) {
            $this->detectors[] = $detector;
        }

        $this->compileKeys($sensitiveKeys);
        $this->compileAllowList($allowList);
    }

    /**
     * A sensible default: e-mails, payment cards, IBANs, international phone
     * numbers, JWTs, authorization headers, well-known API keys, private keys
     * and "password=..." style secrets.
     *
     * IP addresses and US SSNs are opt-in: add IpAddressDetector / UsSsnDetector.
     */
    public static function createDefault(): self
    {
        return new self([
            new AuthorizationHeaderDetector(),
            new JwtDetector(),
            new PrivateKeyDetector(),
            new ApiKeyDetector(),
            new KeyValueSecretDetector(),
            new CreditCardDetector(),
            new IbanDetector(),
            new EmailDetector(),
            new PhoneDetector(),
        ]);
    }

    /* ------------------------------------------------------------------ *
     * Configuration (immutable "wither" API)
     * ------------------------------------------------------------------ */

    public function withDetectors(DetectorInterface ...$detectors): self
    {
        $copy = clone $this;
        $copy->detectors = array_values($detectors);

        return $copy;
    }

    public function withAddedDetectors(DetectorInterface ...$detectors): self
    {
        $copy = clone $this;
        $copy->detectors = [...$this->detectors, ...array_values($detectors)];

        return $copy;
    }

    public function withStrategy(MaskingStrategyInterface $strategy): self
    {
        $copy = clone $this;
        $copy->strategy = $strategy;

        return $copy;
    }

    /**
     * Replace the list of sensitive keys.
     *
     * @param list<string> $keys
     */
    public function withSensitiveKeys(array $keys): self
    {
        $copy = clone $this;
        $copy->compileKeys($keys);

        return $copy;
    }

    /**
     * Add keys to the existing list of sensitive keys.
     */
    public function withAddedSensitiveKeys(string ...$keys): self
    {
        $copy = clone $this;
        $copy->compileKeys([...array_map('strval', array_keys($this->exactKeys)), ...$this->globKeys, ...array_values($keys)]);

        return $copy;
    }

    /**
     * Values that must never be redacted (compared case-insensitively),
     * e.g. a public support address or a well-known test card.
     *
     * @param list<string> $values
     */
    public function withAllowList(array $values): self
    {
        $copy = clone $this;
        $copy->compileAllowList($values);

        return $copy;
    }

    /**
     * When enabled (default), exceptions found in the context are replaced by a
     * plain array (class, message, code, file, line, trace, previous) whose
     * message and trace are redacted. Exception messages often contain
     * user data such as "No account for jane@example.com".
     */
    public function withThrowableSanitizing(bool $enabled): self
    {
        $copy = clone $this;
        $copy->sanitizeThrowables = $enabled;

        return $copy;
    }

    public function withMaxDepth(int $maxDepth): self
    {
        if ($maxDepth < 1) {
            throw new InvalidArgumentException('maxDepth must be at least 1.');
        }

        $copy = clone $this;
        $copy->maxDepth = $maxDepth;

        return $copy;
    }

    /* ------------------------------------------------------------------ *
     * Redaction
     * ------------------------------------------------------------------ */

    /**
     * Redact sensitive data inside a string.
     */
    public function redactString(string $text): string
    {
        if ($text === '') {
            return $text;
        }

        $findings = $this->findings($text);
        if ($findings === []) {
            return $text;
        }

        $result = '';
        $cursor = 0;
        foreach ($findings as $finding) {
            $result .= substr($text, $cursor, $finding->offset - $cursor) . $this->strategy->mask($finding);
            $cursor = $finding->end();
        }

        return $result . substr($text, $cursor);
    }

    /**
     * Redact any value: strings, numbers, arrays (recursively) and, optionally, exceptions.
     * Other objects are returned unchanged.
     */
    public function redact(mixed $value): mixed
    {
        return $this->walk($value, 0);
    }

    /**
     * Redact a PSR-3 context / Monolog extra array.
     *
     * @param array<array-key, mixed> $context
     *
     * @return array<array-key, mixed>
     */
    public function redactContext(array $context): array
    {
        $result = $this->walk($context, 0);

        return is_array($result) ? $result : [];
    }

    /**
     * Report what would be redacted in $text, without changing it.
     * Overlaps are resolved: the longest match wins, then the earliest, then
     * the detector that was registered first.
     *
     * @return list<Finding> sorted by offset
     */
    public function findings(string $text): array
    {
        $candidates = [];
        foreach ($this->detectors as $index => $detector) {
            foreach ($detector->detect($text) as $finding) {
                if (isset($this->allowed[strtolower($finding->value)])) {
                    continue;
                }
                $candidates[] = [$index, $finding];
            }
        }

        if ($candidates === []) {
            return [];
        }

        usort(
            $candidates,
            static fn(array $a, array $b): int => [$b[1]->length, $a[1]->offset, $a[0]] <=> [$a[1]->length, $b[1]->offset, $b[0]],
        );

        $chosen = [];
        foreach ($candidates as [, $finding]) {
            foreach ($chosen as $existing) {
                if ($finding->offset < $existing->end() && $existing->offset < $finding->end()) {
                    continue 2;
                }
            }
            $chosen[] = $finding;
        }

        usort($chosen, static fn(Finding $a, Finding $b): int => $a->offset <=> $b->offset);

        return $chosen;
    }

    /* ------------------------------------------------------------------ *
     * Internals
     * ------------------------------------------------------------------ */

    private function walk(mixed $value, int $depth): mixed
    {
        if (is_string($value)) {
            return $this->redactString($value);
        }

        // A card number logged as an integer is still a card number.
        if (is_int($value) || is_float($value)) {
            $asString = (string) $value;
            $redacted = $this->redactString($asString);

            return $redacted === $asString ? $value : $redacted;
        }

        if (is_array($value)) {
            if ($depth >= $this->maxDepth) {
                return self::MAX_DEPTH_PLACEHOLDER;
            }

            $result = [];
            foreach ($value as $key => $item) {
                if (is_string($key) && $this->isSensitiveKey($key)) {
                    $result[$key] = $item === null ? null : $this->sensitiveKeyPlaceholder;
                    continue;
                }
                $result[$key] = $this->walk($item, $depth + 1);
            }

            return $result;
        }

        if ($this->sanitizeThrowables && $value instanceof Throwable) {
            return $this->sanitizeThrowable($value, $depth);
        }

        return $value;
    }

    /**
     * @return array<string, mixed>
     */
    private function sanitizeThrowable(Throwable $e, int $depth): array
    {
        $data = [
            'class' => $e::class,
            'message' => $this->redactString($e->getMessage()),
            'code' => $e->getCode(),
            'file' => $e->getFile(),
            'line' => $e->getLine(),
            'trace' => $this->redactString($e->getTraceAsString()),
        ];

        $previous = $e->getPrevious();
        if ($previous !== null && $depth < $this->maxDepth) {
            $data['previous'] = $this->sanitizeThrowable($previous, $depth + 1);
        }

        return $data;
    }

    private function isSensitiveKey(string $key): bool
    {
        $normalized = self::normalizeKey($key);

        if (isset($this->exactKeys[$normalized])) {
            return true;
        }

        foreach ($this->globKeys as $pattern) {
            if (fnmatch($pattern, $normalized)) {
                return true;
            }
        }

        return false;
    }

    /**
     * "accessToken", "Access-Token" and "ACCESS_TOKEN" all become "access_token".
     */
    private static function normalizeKey(string $key): string
    {
        $key = (string) preg_replace('/([a-z0-9])([A-Z])/', '$1_$2', $key);
        $key = strtolower($key);
        $key = (string) preg_replace('/[^a-z0-9*]+/', '_', $key);

        return trim($key, '_');
    }

    /**
     * @param list<string> $keys
     */
    private function compileKeys(array $keys): void
    {
        $this->exactKeys = [];
        $this->globKeys = [];

        foreach ($keys as $key) {
            $normalized = self::normalizeKey($key);
            if ($normalized === '') {
                continue;
            }

            if (str_contains($normalized, '*')) {
                $this->globKeys[] = $normalized;
            } else {
                $this->exactKeys[$normalized] = true;
            }
        }
    }

    /**
     * @param list<string> $values
     */
    private function compileAllowList(array $values): void
    {
        $this->allowed = [];
        foreach ($values as $value) {
            $this->allowed[strtolower($value)] = true;
        }
    }
}

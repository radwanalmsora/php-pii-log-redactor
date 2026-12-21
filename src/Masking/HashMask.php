<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Masking;

use InvalidArgumentException;
use Radwanalmsora\PiiLogRedactor\Finding;

/**
 * Replace the value with a keyed hash (HMAC) so the SAME value always produces
 * the SAME placeholder. You can still search for "everything this user did"
 * across log lines without the log revealing who the user is.
 *
 *     new HashMask(secret: getenv('LOG_PII_KEY'));   // [REDACTED:email#3f9a1c2b7d4e]
 *
 * Values are normalised first, so "Jane@Example.com" and "jane@example.com",
 * or "4111 1111 1111 1111" and "4111111111111111", hash identically.
 *
 * Keep the key secret: anyone who has it can confirm a guess for low-entropy values.
 */
final class HashMask implements MaskingStrategyInterface
{
    public function __construct(
        private readonly string $secret,
        private readonly int $length = 12,
        private readonly string $algorithm = 'sha256',
        private readonly string $template = '[REDACTED:{type}#{hash}]',
    ) {
        if ($secret === '') {
            throw new InvalidArgumentException('A non-empty secret is required.');
        }
        if ($length < 6 || $length > 64) {
            throw new InvalidArgumentException('The hash length must be between 6 and 64.');
        }
        if (!in_array($algorithm, hash_hmac_algos(), true)) {
            throw new InvalidArgumentException(sprintf('Unsupported hash algorithm "%s".', $algorithm));
        }
    }

    public function mask(Finding $finding): string
    {
        $hash = substr(
            hash_hmac($this->algorithm, $finding->type . ':' . $this->normalize($finding), $this->secret),
            0,
            $this->length,
        );

        return str_replace(['{type}', '{hash}'], [$finding->type, $hash], $this->template);
    }

    private function normalize(Finding $finding): string
    {
        return match ($finding->type) {
            'email' => strtolower(trim($finding->value)),
            'credit_card', 'iban', 'phone', 'us_ssn' => strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', $finding->value)),
            default => trim($finding->value),
        };
    }
}

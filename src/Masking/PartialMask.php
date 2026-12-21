<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Masking;

use InvalidArgumentException;
use Radwanalmsora\PiiLogRedactor\Finding;

/**
 * Keep just enough of the value to be useful when debugging:
 *
 *   credit_card, iban, phone, us_ssn  ->  last N characters kept, separators preserved
 *                                         4111 1111 1111 1111 -> **** **** **** 1111
 *   email                             ->  first letter and domain kept   j***@example.com
 *   ip_address                        ->  network part kept              203.0.*.*
 *
 * Every other type (tokens, keys, secrets...) is fully masked by the fallback strategy.
 */
final class PartialMask implements MaskingStrategyInterface
{
    private const KEEP_LAST = ['credit_card', 'iban', 'phone', 'us_ssn'];

    private readonly MaskingStrategyInterface $fallback;

    public function __construct(
        private readonly int $visible = 4,
        private readonly string $maskChar = '*',
        ?MaskingStrategyInterface $fallback = null,
    ) {
        if ($visible < 0 || $visible > 8) {
            throw new InvalidArgumentException('The number of visible characters must be between 0 and 8.');
        }
        if ($maskChar === '') {
            throw new InvalidArgumentException('The mask character must not be empty.');
        }

        $this->fallback = $fallback ?? new FullMask();
    }

    public function mask(Finding $finding): string
    {
        if (in_array($finding->type, self::KEEP_LAST, true)) {
            return $this->keepLast($finding->value);
        }

        if ($finding->type === 'email' && str_contains($finding->value, '@')) {
            [$local, $domain] = explode('@', $finding->value, 2);

            return substr($local, 0, 1) . str_repeat($this->maskChar, 3) . '@' . $domain;
        }

        if ($finding->type === 'ip_address') {
            return $this->maskIp($finding->value);
        }

        return $this->fallback->mask($finding);
    }

    private function keepLast(string $value): string
    {
        $chars = str_split($value);
        $kept = 0;

        for ($i = count($chars) - 1; $i >= 0; --$i) {
            if (!ctype_alnum($chars[$i])) {
                continue;
            }
            if ($kept < $this->visible) {
                ++$kept;
            } else {
                $chars[$i] = $this->maskChar;
            }
        }

        return implode('', $chars);
    }

    private function maskIp(string $ip): string
    {
        if (str_contains($ip, ':')) {
            return strstr($ip, ':', true) . ':' . str_repeat($this->maskChar, 4);
        }

        $octets = explode('.', $ip);

        return $octets[0] . '.' . ($octets[1] ?? $this->maskChar) . '.' . $this->maskChar . '.' . $this->maskChar;
    }
}

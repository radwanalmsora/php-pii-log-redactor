<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Internal;

/**
 * Checksum helpers used to cut false positives.
 *
 * @internal
 */
final class Checksum
{
    private function __construct() {}

    /**
     * Luhn (mod 10) check. $digits must contain digits only.
     */
    public static function luhn(string $digits): bool
    {
        $length = strlen($digits);
        if ($length === 0) {
            return false;
        }

        $sum = 0;
        $double = false;
        for ($i = $length - 1; $i >= 0; --$i) {
            $digit = (int) $digits[$i];
            if ($double) {
                $digit *= 2;
                if ($digit > 9) {
                    $digit -= 9;
                }
            }
            $sum += $digit;
            $double = !$double;
        }

        return $sum % 10 === 0;
    }

    /**
     * ISO 13616 IBAN mod-97 check. Spaces are ignored.
     */
    public static function iban(string $iban): bool
    {
        $iban = strtoupper((string) preg_replace('/\s+/', '', $iban));
        $length = strlen($iban);
        if ($length < 15 || $length > 34 || preg_match('/^[A-Z]{2}\d{2}[A-Z0-9]+$/', $iban) !== 1) {
            return false;
        }

        $rearranged = substr($iban, 4) . substr($iban, 0, 4);
        $numeric = '';
        foreach (str_split($rearranged) as $char) {
            $numeric .= ctype_alpha($char) ? (string) (ord($char) - 55) : $char;
        }

        $remainder = 0;
        foreach (str_split($numeric, 7) as $chunk) {
            $remainder = (int) ($remainder . $chunk) % 97;
        }

        return $remainder === 1;
    }
}

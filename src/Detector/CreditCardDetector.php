<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

use Radwanalmsora\PiiLogRedactor\Internal\Checksum;

/**
 * Payment card numbers (PAN).
 *
 * A candidate is only reported when it passes the Luhn checksum AND matches
 * the length and prefix (IIN range) of a known card network. This keeps
 * timestamps, order numbers and other long digit strings out of the results.
 */
final class CreditCardDetector extends AbstractRegexDetector
{
    /**
     * @var array<string, array{pattern: string, lengths: list<int>}>
     */
    private const NETWORKS = [
        'visa' => ['pattern' => '/^4/', 'lengths' => [13, 16, 19]],
        'mastercard' => ['pattern' => '/^(?:5[1-5]\d{2}|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)/', 'lengths' => [16]],
        'amex' => ['pattern' => '/^3[47]/', 'lengths' => [15]],
        'discover' => ['pattern' => '/^(?:6011|65|64[4-9])/', 'lengths' => [16, 17, 18, 19]],
        'diners' => ['pattern' => '/^(?:36|38|30[0-5])/', 'lengths' => [14]],
        'jcb' => ['pattern' => '/^35(?:2[89]|[3-8]\d)/', 'lengths' => [16, 17, 18, 19]],
        'unionpay' => ['pattern' => '/^62/', 'lengths' => [16, 17, 18, 19]],
        'maestro' => ['pattern' => '/^(?:5018|5020|5038|6304|6759|676[1-3])/', 'lengths' => [12, 13, 14, 15, 16, 17, 18, 19]],
    ];

    public function type(): string
    {
        return 'credit_card';
    }

    protected function patterns(): array
    {
        return [
            '/(?<!\d)(?:\d{13,19}|\d{4}(?:[ \-]\d{4}){3}(?:[ \-]\d{1,3})?|\d{4}[ \-]\d{6}[ \-]\d{4,5})(?!\d)/',
        ];
    }

    protected function accept(string $value): bool
    {
        $digits = (string) preg_replace('/\D/', '', $value);
        $length = strlen($digits);

        if ($length < 12 || $length > 19 || !Checksum::luhn($digits)) {
            return false;
        }

        foreach (self::NETWORKS as $network) {
            if (in_array($length, $network['lengths'], true) && preg_match($network['pattern'], $digits) === 1) {
                return true;
            }
        }

        return false;
    }
}

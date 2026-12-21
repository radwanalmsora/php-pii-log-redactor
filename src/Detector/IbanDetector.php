<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

use Radwanalmsora\PiiLogRedactor\Internal\Checksum;

/**
 * International Bank Account Numbers, validated with the ISO 13616 mod-97 checksum.
 */
final class IbanDetector extends AbstractRegexDetector
{
    public function type(): string
    {
        return 'iban';
    }

    protected function patterns(): array
    {
        return [
            '/(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])/',
        ];
    }

    protected function accept(string $value): bool
    {
        return Checksum::iban($value);
    }
}

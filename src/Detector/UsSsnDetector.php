<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * US Social Security Numbers in the AAA-GG-SSSS format (invalid ranges excluded).
 */
final class UsSsnDetector extends AbstractRegexDetector
{
    public function type(): string
    {
        return 'us_ssn';
    }

    protected function patterns(): array
    {
        return [
            '/(?<![\d\-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d\-])/',
        ];
    }
}

<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * E-mail addresses (ASCII local part and domain).
 */
final class EmailDetector extends AbstractRegexDetector
{
    public function type(): string
    {
        return 'email';
    }

    protected function patterns(): array
    {
        return [
            '/(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}/',
        ];
    }
}

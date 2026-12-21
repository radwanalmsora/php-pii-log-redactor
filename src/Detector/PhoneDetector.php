<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * Phone numbers.
 *
 * Detects international numbers that start with "+" (E.164, 8-15 digits, with
 * optional spaces, dots, dashes and parentheses) and, optionally, North American
 * numbers written with separators such as "(555) 123-4567".
 *
 * Numbers in other national formats are deliberately NOT guessed, because bare
 * digit strings are too ambiguous. Add a RegexDetector for your own country.
 */
final class PhoneDetector extends AbstractRegexDetector
{
    public function __construct(private readonly bool $includeNorthAmericanFormat = true) {}

    public function type(): string
    {
        return 'phone';
    }

    protected function patterns(): array
    {
        $patterns = [
            '/(?<![\w+])\+[1-9](?:[ .\-()]{0,2}\d){7,14}(?!\d)/',
        ];

        if ($this->includeNorthAmericanFormat) {
            $patterns[] = '/(?<![\w.+\-])(?:\+?1[ .\-]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[ .\-]\d{3}[ .\-]\d{4}(?!\d)/';
        }

        return $patterns;
    }

    protected function accept(string $value): bool
    {
        $digits = strlen((string) preg_replace('/\D/', '', $value));

        return $digits >= 8 && $digits <= 15;
    }
}

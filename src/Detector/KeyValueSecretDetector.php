<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * Secrets written as "name=value" or "name: value" inside free text, URLs,
 * query strings, JSON fragments and form bodies, e.g.
 *
 *     https://api.example.com/cb?access_token=abc123&x=1
 *     {"password":"hunter2"}
 *
 * Only the value is reported; the key stays readable.
 */
final class KeyValueSecretDetector extends AbstractRegexDetector
{
    public function type(): string
    {
        return 'secret';
    }

    protected function patterns(): array
    {
        return [
            '/(?<![A-Za-z0-9])[A-Za-z0-9_\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|signature)["\']?\s*[:=]\s*["\']?\K[^\s"\'&,;]{3,}/i',
        ];
    }
}

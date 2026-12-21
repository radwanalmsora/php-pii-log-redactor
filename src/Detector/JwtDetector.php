<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * JSON Web Tokens (header.payload.signature).
 */
final class JwtDetector extends AbstractRegexDetector
{
    public function type(): string
    {
        return 'jwt';
    }

    protected function patterns(): array
    {
        return [
            '/(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*/',
        ];
    }
}

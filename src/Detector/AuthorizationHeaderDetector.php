<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * Credentials in HTTP authorization headers.
 *
 * Only the credential is reported, so "Bearer [REDACTED:authorization]"
 * keeps the scheme visible for debugging.
 */
final class AuthorizationHeaderDetector extends AbstractRegexDetector
{
    public function type(): string
    {
        return 'authorization';
    }

    protected function patterns(): array
    {
        return [
            // "Bearer <token>" anywhere in the text.
            '/\bBearer\s+\K[A-Za-z0-9\-._~+\/]{8,}={0,2}/',
            // "Authorization: Basic|Digest|Token|... <credentials>"
            '/\bAuthorization["\']?\s*[:=]\s*["\']?(?:Basic|Digest|Token|Negotiate|ApiKey)\s+\K[A-Za-z0-9\-._~+\/]{8,}={0,2}/i',
        ];
    }
}

<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * PEM-encoded private keys (RSA, EC, OpenSSH, PGP-style "PRIVATE KEY" blocks).
 * Truncated keys (no END line) are redacted up to the end of the base64 block.
 */
final class PrivateKeyDetector extends AbstractRegexDetector
{
    public function type(): string
    {
        return 'private_key';
    }

    protected function patterns(): array
    {
        return [
            '/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/',
            '/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[A-Za-z0-9+\/=\s]+/',
        ];
    }
}

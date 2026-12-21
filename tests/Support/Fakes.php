<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Tests\Support;

/**
 * Fake credentials for tests. They are assembled at runtime so that this
 * repository never contains strings that secret scanners (GitHub push
 * protection, gitleaks, ...) would flag as real leaked credentials.
 */
final class Fakes
{
    public static function awsKey(): string
    {
        return 'AKIA' . 'IOSFODNN7EXAMPLE';
    }

    public static function githubToken(): string
    {
        return 'gh' . 'p_' . str_repeat('a1B2', 9);
    }

    public static function stripeKey(): string
    {
        return 'sk_' . 'live_' . str_repeat('Z9y8', 6);
    }

    public static function slackToken(): string
    {
        return 'xox' . 'b-' . '123456789012-abcdefABCDEF';
    }

    public static function googleKey(): string
    {
        return 'AI' . 'za' . str_repeat('Ab3_', 8) . 'xyz';
    }

    public static function jwt(): string
    {
        return 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123_-xyz';
    }

    public static function privateKey(string $inside = "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEA\nQmFkZmFrZWJhZGZha2U="): string
    {
        return '-----BEGIN ' . "PRIVATE KEY-----\n" . $inside . "\n-----END " . 'PRIVATE KEY-----';
    }
}

<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * IPv4 and IPv6 addresses. IP addresses can be personal data (e.g. under GDPR),
 * but they are also essential for debugging, so this detector is opt-in.
 */
final class IpAddressDetector extends AbstractRegexDetector
{
    /**
     * @param bool $includePrivateRanges when false, private (RFC 1918) and
     *                                   reserved (loopback, link-local, ...) addresses are left untouched
     */
    public function __construct(private readonly bool $includePrivateRanges = true) {}

    public function type(): string
    {
        return 'ip_address';
    }

    protected function patterns(): array
    {
        return [
            '/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/',
            '/(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])/',
        ];
    }

    protected function accept(string $value): bool
    {
        if (strlen($value) < 3 || filter_var($value, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        if ($this->includePrivateRanges) {
            return true;
        }

        return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }
}

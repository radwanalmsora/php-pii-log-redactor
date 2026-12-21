<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

/**
 * API keys and access tokens with well-known, recognisable formats:
 * AWS, GitHub, GitLab, Stripe, Slack, Google, SendGrid, npm, Shopify,
 * OpenAI and Anthropic.
 */
final class ApiKeyDetector extends AbstractRegexDetector
{
    public function type(): string
    {
        return 'api_key';
    }

    protected function patterns(): array
    {
        return [
            // AWS access key IDs
            '/(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}(?![A-Za-z0-9])/',
            // GitHub tokens (classic and fine-grained)
            '/(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,255}(?![A-Za-z0-9_])/',
            '/(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,255}/',
            // GitLab personal access tokens
            '/(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_\-]{20,}/',
            // Stripe secret / restricted keys and webhook secrets
            '/(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,99}/',
            '/(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{16,99}/',
            // Slack tokens
            '/(?<![A-Za-z0-9])xox[abeoprs]-[A-Za-z0-9\-]{10,250}/',
            // Google API keys
            '/(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])/',
            // SendGrid
            '/(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}/',
            // npm automation / publish tokens
            '/(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/',
            // Shopify access tokens
            '/(?<![A-Za-z0-9])shp(?:at|ss|ca|pa)_[a-f0-9]{32}/',
            // OpenAI / Anthropic style secret keys
            '/(?<![A-Za-z0-9_\-])sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}/',
        ];
    }
}

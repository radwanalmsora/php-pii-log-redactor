<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Masking;

use Radwanalmsora\PiiLogRedactor\Finding;

/**
 * Replace the whole value with a fixed placeholder. This is the default and the
 * safest strategy: nothing about the original value survives.
 *
 * The token {type} in the template is replaced by the detector type.
 *
 *     new FullMask();                  // [REDACTED:email]
 *     new FullMask('***');             // ***
 */
final class FullMask implements MaskingStrategyInterface
{
    public function __construct(private readonly string $template = '[REDACTED:{type}]') {}

    public function mask(Finding $finding): string
    {
        return str_replace('{type}', $finding->type, $this->template);
    }
}

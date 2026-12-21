<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Masking;

use Radwanalmsora\PiiLogRedactor\Finding;

interface MaskingStrategyInterface
{
    /**
     * Return the text that replaces the sensitive value in the log.
     */
    public function mask(Finding $finding): string;
}

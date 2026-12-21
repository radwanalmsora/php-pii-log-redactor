<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

use Radwanalmsora\PiiLogRedactor\Finding;

interface DetectorInterface
{
    /**
     * Short machine-friendly label for what this detector finds (e.g. "email").
     * It is used in placeholders such as [REDACTED:email].
     */
    public function type(): string;

    /**
     * Locate all sensitive values in $text.
     *
     * @return list<Finding>
     */
    public function detect(string $text): array;
}

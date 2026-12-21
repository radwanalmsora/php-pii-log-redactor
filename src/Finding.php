<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor;

/**
 * A single piece of sensitive data located inside a string.
 *
 * Offsets and lengths are expressed in bytes (as returned by PCRE).
 */
final class Finding
{
    public function __construct(
        public readonly string $type,
        public readonly int $offset,
        public readonly int $length,
        public readonly string $value,
    ) {}

    /**
     * Byte offset of the first byte AFTER the finding.
     */
    public function end(): int
    {
        return $this->offset + $this->length;
    }
}

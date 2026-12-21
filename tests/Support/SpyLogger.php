<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Tests\Support;

use Psr\Log\AbstractLogger;
use Stringable;

/**
 * Minimal PSR-3 logger that remembers what it was asked to log.
 */
final class SpyLogger extends AbstractLogger
{
    /** @var list<array{mixed, string, array<array-key, mixed>}> */
    public array $records = [];

    /**
     * @param mixed                   $level
     * @param array<array-key, mixed> $context
     */
    public function log($level, string|Stringable $message, array $context = []): void
    {
        $this->records[] = [$level, (string) $message, $context];
    }
}

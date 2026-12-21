<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Psr3;

use Psr\Log\LoggerInterface;
use Psr\Log\LoggerTrait;
use Radwanalmsora\PiiLogRedactor\Redactor;
use Stringable;

/**
 * PSR-3 decorator: wraps ANY PSR-3 logger (Monolog, Laravel, Symfony, your own)
 * and redacts the message and context before delegating to it.
 */
final class RedactingLogger implements LoggerInterface
{
    use LoggerTrait;

    private readonly Redactor $redactor;

    public function __construct(private readonly LoggerInterface $logger, ?Redactor $redactor = null)
    {
        $this->redactor = $redactor ?? Redactor::createDefault();
    }

    public function log($level, string|Stringable $message, array $context = []): void
    {
        $this->logger->log(
            $level,
            $this->redactor->redactString((string) $message),
            $this->redactor->redactContext($context),
        );
    }
}

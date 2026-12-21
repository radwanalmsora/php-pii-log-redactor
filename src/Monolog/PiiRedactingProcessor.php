<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Monolog;

use Monolog\LogRecord;
use Monolog\Processor\ProcessorInterface;
use Radwanalmsora\PiiLogRedactor\Redactor;

/**
 * Monolog 3 processor that redacts the message, context and (optionally) extra
 * fields of every record before it reaches a handler.
 *
 * Processors run in reverse order of registration. Register this one FIRST on a
 * Logger (or attach it to the handler) so that it runs LAST, after processors
 * such as WebProcessor or IntrospectionProcessor have added their data.
 */
final class PiiRedactingProcessor implements ProcessorInterface
{
    private readonly Redactor $redactor;

    public function __construct(?Redactor $redactor = null, private readonly bool $redactExtra = true)
    {
        $this->redactor = $redactor ?? Redactor::createDefault();
    }

    public function __invoke(LogRecord $record): LogRecord
    {
        return $record->with(
            message: $this->redactor->redactString($record->message),
            context: $this->redactor->redactContext($record->context),
            extra: $this->redactExtra ? $this->redactor->redactContext($record->extra) : $record->extra,
        );
    }
}

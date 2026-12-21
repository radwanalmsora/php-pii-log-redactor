<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Tests\Monolog;

use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\Logger;
use Monolog\LogRecord;
use PHPUnit\Framework\TestCase;
use Radwanalmsora\PiiLogRedactor\Masking\PartialMask;
use Radwanalmsora\PiiLogRedactor\Monolog\PiiRedactingProcessor;
use Radwanalmsora\PiiLogRedactor\Redactor;
use RuntimeException;

final class PiiRedactingProcessorTest extends TestCase
{
    public function testRedactsMessageContextAndExtra(): void
    {
        $handler = new TestHandler();
        $logger = new Logger('app', [$handler]);
        $logger->pushProcessor(new PiiRedactingProcessor());

        $logger->info(
            'Signup by jane@example.com',
            ['card' => '4111 1111 1111 1111', 'password' => 'hunter2', 'user' => ['phone' => '+967 777 123 456']],
        );

        $record = $handler->getRecords()[0];

        self::assertSame('Signup by [REDACTED:email]', $record->message);
        self::assertSame(
            ['card' => '[REDACTED:credit_card]', 'password' => '[REDACTED]', 'user' => ['phone' => '[REDACTED:phone]']],
            $record->context,
        );
        self::assertSame(Level::Info, $record->level);
        self::assertSame('app', $record->channel);
    }

    public function testRunsAfterProcessorsThatWereRegisteredLater(): void
    {
        $handler = new TestHandler();
        $logger = new Logger('app', [$handler]);

        // Registered first => runs last.
        $logger->pushProcessor(new PiiRedactingProcessor());
        // Registered second => runs first, and adds personal data to "extra".
        $logger->pushProcessor(static function (LogRecord $record): LogRecord {
            $record->extra['contact'] = 'jane@example.com';

            return $record;
        });

        $logger->warning('hello');

        self::assertSame('[REDACTED:email]', $handler->getRecords()[0]->extra['contact']);
    }

    public function testExtraCanBeLeftAlone(): void
    {
        $handler = new TestHandler();
        $logger = new Logger('app', [$handler]);
        $logger->pushProcessor(new PiiRedactingProcessor(null, false));
        $logger->pushProcessor(static function (LogRecord $record): LogRecord {
            $record->extra['contact'] = 'jane@example.com';

            return $record;
        });

        $logger->info('hi');

        self::assertSame('jane@example.com', $handler->getRecords()[0]->extra['contact']);
    }

    public function testWorksWhenAttachedToAHandler(): void
    {
        $handler = new TestHandler();
        $handler->pushProcessor(new PiiRedactingProcessor());
        $logger = new Logger('app', [$handler]);

        $logger->error('bad mail jane@example.com');

        self::assertSame('bad mail [REDACTED:email]', $handler->getRecords()[0]->message);
    }

    public function testAcceptsACustomRedactor(): void
    {
        $handler = new TestHandler();
        $logger = new Logger('app', [$handler]);
        $logger->pushProcessor(new PiiRedactingProcessor(Redactor::createDefault()->withStrategy(new PartialMask())));

        $logger->info('mail jane@example.com');

        self::assertSame('mail j***@example.com', $handler->getRecords()[0]->message);
    }

    public function testSanitisesExceptionsInContext(): void
    {
        $handler = new TestHandler();
        $logger = new Logger('app', [$handler]);
        $logger->pushProcessor(new PiiRedactingProcessor());

        $logger->error('failed', ['exception' => new RuntimeException('no user jane@example.com')]);

        $context = $handler->getRecords()[0]->context;
        self::assertIsArray($context['exception']);
        self::assertSame('no user [REDACTED:email]', $context['exception']['message']);
    }
}

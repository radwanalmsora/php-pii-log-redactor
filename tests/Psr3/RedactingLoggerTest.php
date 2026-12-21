<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Tests\Psr3;

use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;
use Radwanalmsora\PiiLogRedactor\Psr3\RedactingLogger;
use Radwanalmsora\PiiLogRedactor\Redactor;
use Radwanalmsora\PiiLogRedactor\Tests\Support\SpyLogger;
use Stringable;

final class RedactingLoggerTest extends TestCase
{
    public function testRedactsMessageAndContextBeforeDelegating(): void
    {
        $spy = new SpyLogger();
        $logger = new RedactingLogger($spy);

        $logger->info('Hello jane@example.com', ['token' => 'abc', 'card' => '4111111111111111']);

        self::assertSame(
            [[LogLevel::INFO, 'Hello [REDACTED:email]', ['token' => '[REDACTED]', 'card' => '[REDACTED:credit_card]']]],
            $spy->records,
        );
    }

    public function testAcceptsStringableMessagesAndKeepsTheLevel(): void
    {
        $spy = new SpyLogger();
        $logger = new RedactingLogger($spy);

        $message = new class implements Stringable {
            public function __toString(): string
            {
                return 'from jane@example.com';
            }
        };

        $logger->log(LogLevel::CRITICAL, $message);

        self::assertSame([[LogLevel::CRITICAL, 'from [REDACTED:email]', []]], $spy->records);
    }

    public function testUsesAGivenRedactor(): void
    {
        $spy = new SpyLogger();
        $logger = new RedactingLogger($spy, new Redactor());

        $logger->debug('jane@example.com');

        self::assertSame('jane@example.com', $spy->records[0][1]);
    }
}

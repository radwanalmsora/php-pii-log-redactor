<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Tests\Masking;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Radwanalmsora\PiiLogRedactor\Detector\CreditCardDetector;
use Radwanalmsora\PiiLogRedactor\Detector\EmailDetector;
use Radwanalmsora\PiiLogRedactor\Finding;
use Radwanalmsora\PiiLogRedactor\Masking\FullMask;
use Radwanalmsora\PiiLogRedactor\Masking\HashMask;
use Radwanalmsora\PiiLogRedactor\Masking\PartialMask;
use Radwanalmsora\PiiLogRedactor\Redactor;

final class MaskingTest extends TestCase
{
    private static function finding(string $type, string $value): Finding
    {
        return new Finding($type, 0, strlen($value), $value);
    }

    public function testFullMaskUsesTypeInDefaultTemplate(): void
    {
        self::assertSame('[REDACTED:email]', (new FullMask())->mask(self::finding('email', 'a@b.com')));
        self::assertSame('***', (new FullMask('***'))->mask(self::finding('email', 'a@b.com')));
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function partialCases(): iterable
    {
        yield 'card' => ['credit_card', '4111 1111 1111 1111', '**** **** **** 1111'];
        yield 'card plain' => ['credit_card', '4111111111111111', '************1111'];
        yield 'iban' => ['iban', 'GB82 WEST 1234 5698 7654 32', '**** **** **** **** **54 32'];
        yield 'phone' => ['phone', '+967 777 123 456', '+*** *** **3 456'];
        yield 'ssn' => ['us_ssn', '123-45-6789', '***-**-6789'];
        yield 'email' => ['email', 'jane@example.com', 'j***@example.com'];
        yield 'ipv4' => ['ip_address', '203.0.113.9', '203.0.*.*'];
        yield 'ipv6' => ['ip_address', '2001:4860:4860::8888', '2001:****'];
        yield 'token falls back to full mask' => ['api_key', 'abcdef', '[REDACTED:api_key]'];
    }

    #[DataProvider('partialCases')]
    public function testPartialMask(string $type, string $value, string $expected): void
    {
        self::assertSame($expected, (new PartialMask())->mask(self::finding($type, $value)));
    }

    public function testPartialMaskCanShowFewerCharactersAndCustomMaskChar(): void
    {
        self::assertSame(
            'XXXXXXXXXXXXXX11',
            (new PartialMask(2, 'X'))->mask(self::finding('credit_card', '4111111111111111')),
        );
    }

    public function testPartialMaskValidatesArguments(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new PartialMask(99);
    }

    public function testPartialMaskRejectsEmptyMaskChar(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new PartialMask(4, '');
    }

    public function testHashMaskIsDeterministicAndNormalised(): void
    {
        $mask = new HashMask('k3y');

        $a = $mask->mask(self::finding('email', 'Jane@Example.com'));
        $b = $mask->mask(self::finding('email', 'jane@example.com'));

        self::assertSame($a, $b);
        self::assertMatchesRegularExpression('/^\[REDACTED:email#[0-9a-f]{12}\]$/', $a);
        self::assertSame(
            $mask->mask(self::finding('credit_card', '4111 1111 1111 1111')),
            $mask->mask(self::finding('credit_card', '4111-1111-1111-1111')),
        );
    }

    public function testHashMaskDependsOnValueTypeAndKey(): void
    {
        $finding = self::finding('email', 'jane@example.com');

        self::assertNotSame((new HashMask('one'))->mask($finding), (new HashMask('two'))->mask($finding));
        self::assertNotSame(
            (new HashMask('one'))->mask($finding),
            (new HashMask('one'))->mask(self::finding('email', 'bob@example.com')),
        );
        self::assertNotSame(
            (new HashMask('one'))->mask(self::finding('phone', 'abc12345')),
            (new HashMask('one'))->mask(self::finding('email', 'abc12345')),
        );
    }

    public function testHashMaskLengthAndTemplate(): void
    {
        $mask = new HashMask('k', 8, 'sha256', '<{type}:{hash}>');

        self::assertMatchesRegularExpression('/^<email:[0-9a-f]{8}>$/', $mask->mask(self::finding('email', 'a@b.com')));
    }

    /**
     * @return iterable<string, array{string, int, string}>
     */
    public static function invalidHashArguments(): iterable
    {
        yield 'empty secret' => ['', 12, 'sha256'];
        yield 'length too small' => ['k', 2, 'sha256'];
        yield 'length too large' => ['k', 65, 'sha256'];
        yield 'unknown algorithm' => ['k', 12, 'nope'];
    }

    #[DataProvider('invalidHashArguments')]
    public function testHashMaskValidatesArguments(string $secret, int $length, string $algorithm): void
    {
        $this->expectException(InvalidArgumentException::class);
        new HashMask($secret, $length, $algorithm);
    }

    public function testStrategiesPlugIntoTheRedactor(): void
    {
        $redactor = (new Redactor([new EmailDetector(), new CreditCardDetector()]))->withStrategy(new PartialMask());

        self::assertSame(
            'j***@example.com paid with **** **** **** 1111',
            $redactor->redactString('jane@example.com paid with 4111 1111 1111 1111'),
        );
    }
}

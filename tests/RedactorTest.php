<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Tests;

use InvalidArgumentException;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Radwanalmsora\PiiLogRedactor\Detector\EmailDetector;
use Radwanalmsora\PiiLogRedactor\Detector\IpAddressDetector;
use Radwanalmsora\PiiLogRedactor\Detector\RegexDetector;
use Radwanalmsora\PiiLogRedactor\Masking\FullMask;
use Radwanalmsora\PiiLogRedactor\Redactor;
use Radwanalmsora\PiiLogRedactor\Tests\Support\Fakes;
use RuntimeException;
use stdClass;

final class RedactorTest extends TestCase
{
    public function testRedactsSeveralKindsOfDataInOneMessage(): void
    {
        $redactor = Redactor::createDefault();

        self::assertSame(
            'Payment failed for [REDACTED:email] card [REDACTED:credit_card] phone [REDACTED:phone]',
            $redactor->redactString('Payment failed for jane@example.com card 4111 1111 1111 1111 phone +967 777 123 456'),
        );
    }

    public function testLeavesCleanTextUntouched(): void
    {
        $text = 'User 42 logged in from the dashboard in 120ms';

        self::assertSame($text, Redactor::createDefault()->redactString($text));
        self::assertSame('', Redactor::createDefault()->redactString(''));
    }

    public function testBearerJwtIsReportedAsAuthorizationAndKeepsTheScheme(): void
    {
        self::assertSame(
            'Authorization: Bearer [REDACTED:authorization]',
            Redactor::createDefault()->redactString('Authorization: Bearer ' . Fakes::jwt()),
        );
    }

    public function testStandaloneJwtIsRedacted(): void
    {
        self::assertSame(
            'token is [REDACTED:jwt]!',
            Redactor::createDefault()->withDetectors(new \Radwanalmsora\PiiLogRedactor\Detector\JwtDetector())->redactString('token is ' . Fakes::jwt() . '!'),
        );
    }

    public function testSecretsInUrlsKeepTheKeyReadable(): void
    {
        self::assertSame(
            'GET /cb?access_token=[REDACTED:secret]&state=ok',
            Redactor::createDefault()->redactString('GET /cb?access_token=abc123xyz&state=ok'),
        );
    }

    public function testApiKeyWinsOverGenericSecretWhenRangesAreIdentical(): void
    {
        self::assertSame(
            'api_key=[REDACTED:api_key]',
            Redactor::createDefault()->redactString('api_key=' . Fakes::stripeKey()),
        );
    }

    public function testLongestMatchWinsOverlaps(): void
    {
        $text = 'before ' . Fakes::privateKey("MIIB\nowner jane@example.com\nQmFk") . ' after';

        self::assertSame('before [REDACTED:private_key] after', Redactor::createDefault()->redactString($text));
    }

    public function testTruncatedPrivateKeyIsStillRedacted(): void
    {
        $text = '-----BEGIN ' . "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn\n";

        self::assertSame('[REDACTED:private_key]"}', Redactor::createDefault()->redactString($text . '"}'));
    }

    public function testContextIsRedactedRecursively(): void
    {
        $result = Redactor::createDefault()->redactContext([
            'user' => ['email' => 'jane@example.com', 'id' => 7, 'tags' => ['a', 'b']],
            'ok' => true,
            'nothing' => null,
            'ratio' => 0.5,
        ]);

        self::assertSame([
            'user' => ['email' => '[REDACTED:email]', 'id' => 7, 'tags' => ['a', 'b']],
            'ok' => true,
            'nothing' => null,
            'ratio' => 0.5,
        ], $result);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function sensitiveKeys(): iterable
    {
        foreach ([
            'password', 'Password', 'PASSWORD', 'userPassword', 'user_password', 'db-password',
            'accessToken', 'Access-Token', 'refresh_token', 'X-Api-Key', 'apiKey', 'APIKEY',
            'Authorization', 'client_secret', 'csrf_token', 'cvv', 'ssn',
        ] as $key) {
            yield $key => [$key];
        }
    }

    #[DataProvider('sensitiveKeys')]
    public function testSensitiveKeysAreReplacedWholesale(string $key): void
    {
        $result = Redactor::createDefault()->redactContext([$key => ['anything', 'nested']]);

        self::assertSame([$key => '[REDACTED]'], $result);
    }

    public function testNullUnderASensitiveKeyStaysNull(): void
    {
        self::assertSame(['password' => null], Redactor::createDefault()->redactContext(['password' => null]));
    }

    public function testHarmlessKeysAreNotTreatedAsSensitive(): void
    {
        $context = ['tokenizer' => 'fast', 'passenger' => 3, 'compass' => 'north', 'spinner' => 'x'];

        self::assertSame($context, Redactor::createDefault()->redactContext($context));
    }

    public function testCustomSensitiveKeysSupportWildcards(): void
    {
        $redactor = Redactor::createDefault()->withAddedSensitiveKeys('national_id', 'internal_*');

        self::assertSame(
            ['national_id' => '[REDACTED]', 'internal_note' => '[REDACTED]', 'name' => 'ok'],
            $redactor->redactContext(['national_id' => '123', 'internal_note' => 'x', 'name' => 'ok']),
        );
    }

    public function testSensitiveKeysCanBeReplacedEntirely(): void
    {
        $redactor = Redactor::createDefault()->withSensitiveKeys(['only_this']);

        self::assertSame(
            ['password' => 'visible', 'only_this' => '[REDACTED]'],
            $redactor->redactContext(['password' => 'visible', 'only_this' => 'x']),
        );
    }

    public function testNumbersThatLookLikeCardsAreRedacted(): void
    {
        $result = Redactor::createDefault()->redactContext(['card' => 4111111111111111, 'qty' => 42]);

        self::assertSame(['card' => '[REDACTED:credit_card]', 'qty' => 42], $result);
    }

    public function testAllowListKeepsKnownSafeValues(): void
    {
        $redactor = Redactor::createDefault()->withAllowList(['Support@Example.com']);

        self::assertSame(
            'mail support@example.com or [REDACTED:email]',
            $redactor->redactString('mail support@example.com or jane@example.com'),
        );
    }

    public function testIsIdempotent(): void
    {
        $redactor = Redactor::createDefault();
        $once = $redactor->redactString('jane@example.com password=hunter22 4111111111111111');

        self::assertSame($once, $redactor->redactString($once));
    }

    public function testNonAsciiTextAndInvalidUtf8AreHandled(): void
    {
        $redactor = Redactor::createDefault();

        self::assertSame('مرحبا [REDACTED:email]', $redactor->redactString('مرحبا jane@example.com'));
        self::assertSame("\xff\xfe [REDACTED:email]", $redactor->redactString("\xff\xfe jane@example.com"));
    }

    public function testPathologicalInputFinishesQuickly(): void
    {
        $redactor = Redactor::createDefault();
        $inputs = [
            str_repeat('a', 200000) . '@',
            str_repeat('1', 200000),
            str_repeat('a.', 100000) . '@x',
            str_repeat('password=', 20000),
            '-----BEGIN PRIVATE KEY-----' . str_repeat('A', 200000),
        ];

        $start = microtime(true);
        foreach ($inputs as $input) {
            $redactor->redactString($input);
        }

        self::assertLessThan(5.0, microtime(true) - $start);
    }

    public function testExceptionsAreSanitisedByDefault(): void
    {
        $exception = new RuntimeException('No account for jane@example.com', 42, new LogicException('inner bob@example.org'));

        $result = Redactor::createDefault()->redactContext(['exception' => $exception]);

        self::assertIsArray($result['exception']);
        self::assertSame(RuntimeException::class, $result['exception']['class']);
        self::assertSame('No account for [REDACTED:email]', $result['exception']['message']);
        self::assertSame(42, $result['exception']['code']);
        self::assertIsArray($result['exception']['previous']);
        self::assertSame('inner [REDACTED:email]', $result['exception']['previous']['message']);
        self::assertArrayHasKey('trace', $result['exception']);
    }

    public function testExceptionSanitisingCanBeDisabled(): void
    {
        $exception = new RuntimeException('x');

        $result = Redactor::createDefault()->withThrowableSanitizing(false)->redactContext(['exception' => $exception]);

        self::assertSame($exception, $result['exception']);
    }

    public function testOtherObjectsAreReturnedUnchanged(): void
    {
        $object = new stdClass();

        self::assertSame($object, Redactor::createDefault()->redact($object));
    }

    public function testDepthIsLimited(): void
    {
        $redactor = Redactor::createDefault()->withMaxDepth(2);

        self::assertSame(
            ['a' => ['b' => '[REDACTED:max_depth]']],
            $redactor->redactContext(['a' => ['b' => ['c' => 'deep']]]),
        );
    }

    public function testRedactorsAreImmutable(): void
    {
        $base = new Redactor([new EmailDetector()]);
        $changed = $base->withStrategy(new FullMask('***'))->withAddedDetectors(new IpAddressDetector());

        self::assertNotSame($base, $changed);
        self::assertSame('[REDACTED:email] 1.2.3.4', $base->redactString('a@b.com 1.2.3.4'));
        self::assertSame('*** ***', $changed->redactString('a@b.com 1.2.3.4'));
    }

    public function testFindingsAreSortedAndNonOverlapping(): void
    {
        $text = 'x 4111111111111111 y jane@example.com';
        $findings = Redactor::createDefault()->findings($text);

        self::assertSame(['credit_card', 'email'], array_map(static fn($f): string => $f->type, $findings));
        self::assertLessThan($findings[1]->offset, $findings[0]->end());
    }

    public function testCustomDetectorsPlugIn(): void
    {
        $redactor = Redactor::createDefault()->withAddedDetectors(
            new RegexDetector('yemen_mobile', '/(?<!\d)7[01378]\d{7}(?!\d)/'),
        );

        self::assertSame('call [REDACTED:yemen_mobile] now', $redactor->redactString('call 777123456 now'));
    }

    public function testInvalidMaxDepthIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Redactor([], new FullMask(), [], '[REDACTED]', [], true, 0);
    }
}

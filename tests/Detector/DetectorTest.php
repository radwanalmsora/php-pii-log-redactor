<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Tests\Detector;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Radwanalmsora\PiiLogRedactor\Detector\ApiKeyDetector;
use Radwanalmsora\PiiLogRedactor\Detector\AuthorizationHeaderDetector;
use Radwanalmsora\PiiLogRedactor\Detector\CreditCardDetector;
use Radwanalmsora\PiiLogRedactor\Detector\DetectorInterface;
use Radwanalmsora\PiiLogRedactor\Detector\EmailDetector;
use Radwanalmsora\PiiLogRedactor\Detector\IbanDetector;
use Radwanalmsora\PiiLogRedactor\Detector\IpAddressDetector;
use Radwanalmsora\PiiLogRedactor\Detector\JwtDetector;
use Radwanalmsora\PiiLogRedactor\Detector\KeyValueSecretDetector;
use Radwanalmsora\PiiLogRedactor\Detector\PhoneDetector;
use Radwanalmsora\PiiLogRedactor\Detector\RegexDetector;
use Radwanalmsora\PiiLogRedactor\Detector\UsSsnDetector;
use Radwanalmsora\PiiLogRedactor\Tests\Support\Fakes;

final class DetectorTest extends TestCase
{
    /**
     * @param list<string> $expected the exact values that must be found, in order
     */
    #[DataProvider('cases')]
    public function testDetects(DetectorInterface $detector, string $text, array $expected): void
    {
        $values = array_map(
            static fn($finding): string => $finding->value,
            $detector->detect($text),
        );

        self::assertSame($expected, $values);
    }

    public function testFindingOffsetsPointAtTheValue(): void
    {
        $text = 'abc jane@example.com xyz';
        $findings = (new EmailDetector())->detect($text);

        self::assertCount(1, $findings);
        self::assertSame(4, $findings[0]->offset);
        self::assertSame('jane@example.com', substr($text, $findings[0]->offset, $findings[0]->length));
        self::assertSame(20, $findings[0]->end());
        self::assertSame('email', $findings[0]->type);
    }

    /**
     * @return iterable<string, array{DetectorInterface, string, list<string>}>
     */
    public static function cases(): iterable
    {
        $email = new EmailDetector();
        yield 'email: two addresses' => [$email, 'Mail jane@example.com and bob+x@test.org.', ['jane@example.com', 'bob+x@test.org']];
        yield 'email: sub-domain' => [$email, 'a.b@mail.example.co.uk', ['a.b@mail.example.co.uk']];
        yield 'email: no TLD' => [$email, 'user@localhost', []];
        yield 'email: lone at sign' => [$email, 'meet @ noon', []];

        $card = new CreditCardDetector();
        yield 'card: visa plain' => [$card, 'card 4111111111111111 ok', ['4111111111111111']];
        yield 'card: visa spaces' => [$card, 'card 4111 1111 1111 1111.', ['4111 1111 1111 1111']];
        yield 'card: visa dashes' => [$card, '4111-1111-1111-1111', ['4111-1111-1111-1111']];
        yield 'card: mastercard' => [$card, '5500 0055 5555 5559', ['5500 0055 5555 5559']];
        yield 'card: amex spaced' => [$card, '3782 822463 10005', ['3782 822463 10005']];
        yield 'card: amex plain' => [$card, '378282246310005', ['378282246310005']];
        yield 'card: discover' => [$card, '6011111111111117', ['6011111111111117']];
        yield 'card: jcb' => [$card, '3530111333300000', ['3530111333300000']];
        yield 'card: diners' => [$card, '30569309025904', ['30569309025904']];
        yield 'card: fails luhn' => [$card, '4111111111111112', []];
        yield 'card: unix ms timestamp' => [$card, 'ts=1700000000000', []];
        yield 'card: 20 digits' => [$card, '12345678901234567890', []];
        yield 'card: unknown network' => [$card, '1234567812345670', []];

        $iban = new IbanDetector();
        yield 'iban: grouped' => [$iban, 'pay GB82 WEST 1234 5698 7654 32 now', ['GB82 WEST 1234 5698 7654 32']];
        yield 'iban: compact' => [$iban, 'DE89370400440532013000', ['DE89370400440532013000']];
        yield 'iban: bad checksum' => [$iban, 'GB82 WEST 1234 5698 7654 33', []];
        yield 'iban: ordinary word' => [$iban, 'INTERNATIONAL1234', []];

        $phone = new PhoneDetector();
        yield 'phone: yemen' => [$phone, 'call +967 777 123 456.', ['+967 777 123 456']];
        yield 'phone: uk' => [$phone, '+44 20 7946 0958', ['+44 20 7946 0958']];
        yield 'phone: nanp with country code' => [$phone, '+1 (555) 123-4567', ['+1 (555) 123-4567']];
        yield 'phone: nanp parentheses' => [$phone, 'tel (555) 123-4567', ['(555) 123-4567']];
        yield 'phone: nanp dashes' => [$phone, '555-123-4567', ['555-123-4567']];
        yield 'phone: date is not a phone' => [$phone, 'on 2024-01-15 at 10:30', []];
        yield 'phone: timezone offset' => [$phone, '2024-01-15T10:30:00+03:00', []];
        yield 'phone: too short' => [$phone, '+123 45', []];
        yield 'phone: national format off' => [new PhoneDetector(false), '(555) 123-4567', []];

        $jwt = new JwtDetector();
        yield 'jwt: token' => [$jwt, 'token ' . Fakes::jwt() . ' end', [Fakes::jwt()]];
        yield 'jwt: not a token' => [$jwt, 'eyJ only', []];

        $auth = new AuthorizationHeaderDetector();
        yield 'auth: bearer' => [$auth, 'Authorization: Bearer abcdef123456', ['abcdef123456']];
        yield 'auth: basic' => [$auth, 'Authorization: Basic dXNlcjpwYXNz', ['dXNlcjpwYXNz']];
        yield 'auth: json header' => [$auth, '{"Authorization":"Basic dXNlcjpwYXNz"}', ['dXNlcjpwYXNz']];
        yield 'auth: plain english' => [$auth, 'Basic information about the thing', []];

        $apiKey = new ApiKeyDetector();
        yield 'api key: aws' => [$apiKey, 'key=' . Fakes::awsKey(), [Fakes::awsKey()]];
        yield 'api key: github' => [$apiKey, Fakes::githubToken(), [Fakes::githubToken()]];
        yield 'api key: stripe' => [$apiKey, 'using ' . Fakes::stripeKey(), [Fakes::stripeKey()]];
        yield 'api key: slack' => [$apiKey, Fakes::slackToken(), [Fakes::slackToken()]];
        yield 'api key: google' => [$apiKey, Fakes::googleKey(), [Fakes::googleKey()]];
        yield 'api key: lookalike prefix' => [$apiKey, 'task_live_' . str_repeat('a', 30), []];

        $secret = new KeyValueSecretDetector();
        yield 'secret: query string' => [$secret, 'GET /cb?access_token=abc123&x=1', ['abc123']];
        yield 'secret: json' => [$secret, '{"password":"hunter2"}', ['hunter2']];
        yield 'secret: colon' => [$secret, 'password: s3cret!', ['s3cret!']];
        yield 'secret: prefixed key' => [$secret, 'db_password=abc', ['abc']];
        yield 'secret: word that merely starts with token' => [$secret, 'tokenizer=fast', []];
        yield 'secret: nothing' => [$secret, 'no secrets here', []];

        $ssn = new UsSsnDetector();
        yield 'ssn: valid' => [$ssn, 'ssn 123-45-6789', ['123-45-6789']];
        yield 'ssn: area 000' => [$ssn, '000-12-3456', []];
        yield 'ssn: area 666' => [$ssn, '666-12-3456', []];
        yield 'ssn: area 9xx' => [$ssn, '912-12-3456', []];

        $ip = new IpAddressDetector();
        yield 'ip: v4 pair' => [$ip, 'from 10.0.0.1 to 8.8.8.8.', ['10.0.0.1', '8.8.8.8']];
        yield 'ip: v6' => [$ip, 'peer 2001:4860:4860::8888 up', ['2001:4860:4860::8888']];
        yield 'ip: octet out of range' => [$ip, '999.1.1.1', []];
        yield 'ip: time of day' => [$ip, 'at 12:30:45', []];
        yield 'ip: php scope operator' => [$ip, 'Foo::bar()', []];
        yield 'ip: version string' => [$ip, 'v1.2.3', []];
        yield 'ip: public only' => [new IpAddressDetector(false), '192.168.1.1 127.0.0.1 8.8.8.8', ['8.8.8.8']];
    }

    public function testRegexDetectorWithValidator(): void
    {
        $detector = new RegexDetector(
            'yemen_mobile',
            '/(?<!\d)7[01378]\d{7}(?!\d)/',
            static fn(string $value): bool => $value !== '771234567',
        );

        $values = array_map(
            static fn($f): string => $f->value,
            $detector->detect('a 777123456 b 771234567 c 123456789'),
        );

        self::assertSame('yemen_mobile', $detector->type());
        self::assertSame(['777123456'], $values);
    }

    public function testRegexDetectorRejectsBadInput(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new RegexDetector('Bad Type!', '/x/');
    }

    public function testRegexDetectorRejectsInvalidPattern(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new RegexDetector('broken', '/(unclosed/');
    }

    public function testRegexDetectorRejectsEmptyPatternList(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new RegexDetector('empty', []);
    }
}

<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use Radwanalmsora\PiiLogRedactor\Detector\IpAddressDetector;
use Radwanalmsora\PiiLogRedactor\Masking\PartialMask;
use Radwanalmsora\PiiLogRedactor\Redactor;

$redactor = Redactor::createDefault();

echo $redactor->redactString('Payment failed for jane@example.com, card 4111 1111 1111 1111'), PHP_EOL;
echo $redactor->redactString('GET /callback?access_token=abc123xyz&state=ok'), PHP_EOL;

print_r($redactor->redactContext([
    'user' => ['email' => 'jane@example.com', 'password' => 'hunter2'],
    'headers' => ['Authorization' => 'Bearer abcdef123456'],
]));

// Show only what is useful for debugging, and also catch IP addresses.
$partial = $redactor
    ->withStrategy(new PartialMask())
    ->withAddedDetectors(new IpAddressDetector());

echo $partial->redactString('jane@example.com paid with 4111 1111 1111 1111 from 203.0.113.9'), PHP_EOL;

<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use Psr\Log\AbstractLogger;
use Radwanalmsora\PiiLogRedactor\Psr3\RedactingLogger;

// Any PSR-3 logger works; this tiny one just prints.
$inner = new class extends AbstractLogger {
    public function log($level, string|Stringable $message, array $context = []): void
    {
        echo strtoupper((string) $level), ': ', $message, ' ', json_encode($context), PHP_EOL;
    }
};

$logger = new RedactingLogger($inner);

$logger->warning('Login failed for jane@example.com', ['token' => 'abc']);

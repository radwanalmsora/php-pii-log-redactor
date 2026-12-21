<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use Monolog\Formatter\JsonFormatter;
use Monolog\Handler\StreamHandler;
use Monolog\Logger;
use Radwanalmsora\PiiLogRedactor\Monolog\PiiRedactingProcessor;

$handler = new StreamHandler('php://stdout');
$handler->setFormatter(new JsonFormatter());

$logger = new Logger('app', [$handler]);

// Register FIRST: Monolog runs processors in reverse order, so this one runs LAST,
// after every other processor has added its data.
$logger->pushProcessor(new PiiRedactingProcessor());

$logger->info('Signup by jane@example.com', [
    'card' => '4111 1111 1111 1111',
    'password' => 'hunter2',
    'exception' => new RuntimeException('No account for bob@example.org'),
]);

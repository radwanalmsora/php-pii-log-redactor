<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

use Closure;
use InvalidArgumentException;

/**
 * Build a detector from your own pattern(s) without writing a class.
 *
 *     new RegexDetector('national_id', '/\b\d{11}\b/');
 */
final class RegexDetector extends AbstractRegexDetector
{
    /** @var list<string> */
    private readonly array $patterns;

    private readonly ?Closure $validator;

    /**
     * @param string|list<string>         $patterns  complete PCRE pattern(s), with delimiters
     * @param (callable(string): bool)|null $validator optional extra check for each candidate
     */
    public function __construct(
        private readonly string $type,
        string|array $patterns,
        ?callable $validator = null,
    ) {
        if ($type === '' || preg_match('/^[a-z0-9_]+$/', $type) !== 1) {
            throw new InvalidArgumentException('Detector type must match [a-z0-9_]+.');
        }

        $patterns = is_string($patterns) ? [$patterns] : array_values($patterns);
        if ($patterns === []) {
            throw new InvalidArgumentException('At least one pattern is required.');
        }

        foreach ($patterns as $pattern) {
            // A pattern that fails to compile makes preg_match() return false.
            if (@preg_match($pattern, '') === false) {
                throw new InvalidArgumentException(sprintf('Invalid regular expression: %s', $pattern));
            }
        }

        $this->patterns = $patterns;
        $this->validator = $validator === null ? null : $validator(...);
    }

    public function type(): string
    {
        return $this->type;
    }

    protected function patterns(): array
    {
        return $this->patterns;
    }

    protected function accept(string $value): bool
    {
        return $this->validator === null || ($this->validator)($value) === true;
    }
}

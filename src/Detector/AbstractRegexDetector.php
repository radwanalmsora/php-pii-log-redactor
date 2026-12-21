<?php

declare(strict_types=1);

namespace Radwanalmsora\PiiLogRedactor\Detector;

use Radwanalmsora\PiiLogRedactor\Finding;

/**
 * Base class for detectors that are driven by one or more PCRE patterns,
 * with an optional validation step (e.g. a checksum) for each candidate.
 *
 * Patterns may use \K to report only a part of the match.
 */
abstract class AbstractRegexDetector implements DetectorInterface
{
    /**
     * @return list<string> complete PCRE patterns, including delimiters and flags
     */
    abstract protected function patterns(): array;

    /**
     * Return false to discard a candidate that matched a pattern but is not
     * really sensitive (failed checksum, impossible value, ...).
     */
    protected function accept(string $value): bool
    {
        return true;
    }

    public function detect(string $text): array
    {
        $findings = [];
        $seen = [];

        foreach ($this->patterns() as $pattern) {
            $count = preg_match_all($pattern, $text, $matches, PREG_OFFSET_CAPTURE);
            if ($count === false || $count === 0) {
                continue;
            }

            foreach ($matches[0] as [$value, $offset]) {
                $position = $offset . ':' . strlen($value);
                if ($value === '' || isset($seen[$position]) || !$this->accept($value)) {
                    continue;
                }
                $seen[$position] = true;
                $findings[] = new Finding($this->type(), $offset, strlen($value), $value);
            }
        }

        return $findings;
    }
}

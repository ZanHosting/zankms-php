<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use ZanHosting\ZanKms\_enum\CryptoFailure;

/** Why one request got no result from ZanKMS: no data key, no result, or values that did not open. */
final readonly class KmsFailure
{
    /** @param string|null $cause For unavailable, which of its causes it was: no machine token, no answer (with curl's error), 429, a 5xx status, or an answer that was not well formed. */
    public function __construct(
        public CryptoFailure $failure,
        public ?string $cause = null,
    ) {}

    /** The failure as a log row says it: its name, and its cause when it has one. */
    public function describe(): string
    {
        return $this->cause === null
            ? $this->failure->value
            : "{$this->failure->value} ({$this->cause})";
    }
}

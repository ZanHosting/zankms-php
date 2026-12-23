<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use ZanHosting\ZanKms\_enum\CryptoFailure;

/** Reason a single request returned no result from ZanKMS. */
final readonly class KmsFailure
{
    /** @param string|null $cause For `unavailable`, the specific cause: missing machine token, transport/cURL error, HTTP 429, HTTP 5xx, or malformed response. */
    public function __construct(
        public CryptoFailure $failure,
        public ?string $cause = null,
    ) {}

    /** Formats the failure and optional cause for logging. */
    public function describe(): string
    {
        return $this->cause === null
            ? $this->failure->value
            : "{$this->failure->value} ({$this->cause})";
    }
}

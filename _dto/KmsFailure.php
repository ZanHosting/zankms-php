<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use ZanHosting\ZanKms\_enum\KmsFailureReason;

/** Reason a single request returned no result from ZanKMS. */
final readonly class KmsFailure
{
    /**
     * @param string|null $cause For `unavailable`, the specific cause: missing
     *     machine token, transport/cURL error, HTTP 429, HTTP 5xx, or
     *     malformed response. For `invalid_request`, the HTTP status, the
     *     problem's code, and the first refused fields. Both are meant for a
     *     log, and their wording can change in any version. For
     *     `unknown_reason`, the reason as ZanKMS named it. Otherwise null.
     */
    public function __construct(
        public KmsFailureReason $failure,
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

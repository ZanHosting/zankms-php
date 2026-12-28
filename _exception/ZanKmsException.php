<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_exception;

use RuntimeException;
use ZanHosting\ZanKms\_enum\KmsFailureReason;

/** Exception thrown when a single-value ZanKMS call fails. */
final class ZanKmsException extends RuntimeException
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
        public readonly KmsFailureReason $failure,
        public readonly ?string $cause = null,
    ) {
        parent::__construct(
            message: $cause === null
                ? "ZanKMS answered {$failure->value}."
                : "ZanKMS answered {$failure->value} ({$cause}).",
        );
    }
}

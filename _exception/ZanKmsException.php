<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_exception;

use RuntimeException;
use ZanHosting\ZanKms\_enum\CryptoFailure;

/** Exception thrown when a single-value ZanKMS call fails. */
final class ZanKmsException extends RuntimeException
{
    /** @param string|null $cause For `unavailable`, the specific cause: missing machine token, transport/cURL error, HTTP 429, HTTP 5xx, or malformed response. */
    public function __construct(
        public readonly CryptoFailure $failure,
        public readonly ?string $cause = null,
    ) {
        parent::__construct(
            message: $cause === null
                ? "ZanKMS answered {$failure->value}."
                : "ZanKMS answered {$failure->value} ({$cause}).",
        );
    }
}

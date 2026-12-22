<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_exception;

use RuntimeException;
use ZanHosting\ZanKms\_enum\CryptoFailure;

/** A one-value call ZanKMS gave no result for, and why. */
final class ZanKmsException extends RuntimeException
{
    /** @param string|null $cause For unavailable, which of its causes it was: no machine token, no answer (with curl's error), 429, a 5xx status, or an answer that was not well formed. */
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

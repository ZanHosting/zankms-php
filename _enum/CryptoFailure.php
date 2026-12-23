<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_enum;

use function is_string;

/**
 * Failure codes returned by ZanKMS or raised by the client. Cases matching API
 * error responses use the API's wire values.
 */
enum CryptoFailure: string
{
    /** Tampered or malformed blob, or decryption failed with the supplied context. */
    case INVALID = 'invalid';
    /** Blob was encrypted with a context, but none was provided. */
    case CONTEXT_REQUIRED = 'context_required';
    /** Key purpose mismatch (for example, encrypting with a signing key or signing with an encryption key). */
    case WRONG_PURPOSE = 'wrong_purpose';
    /** Target key version uses a different algorithm than `$expectedAlgorithm`, so signing was refused. */
    case WRONG_ALGORITHM = 'wrong_algorithm';
    /** Caller is not authorized for the key, or the key/version does not exist. */
    case FORBIDDEN = 'forbidden';
    /** Key, key version, or organization is disabled. */
    case DISABLED = 'disabled';
    /** Organization exceeds its Free plan key limit; extra keys are decrypt/verify-only until upgraded. */
    case PLAN_LIMIT = 'plan_limit';
    /** No key was specified, and the organization's default key is decrypt/verify-only due to Free plan limits. */
    case DEFAULT_KEY_PLAN_LIMIT = 'default_key_plan_limit';
    /** Key is past the Free plan limit and billing status cannot be confirmed right now; retry later. */
    case BILLING_UNAVAILABLE = 'billing_unavailable';
    /**
     * Request payload was rejected (for example, omitting a key ID on a
     * multi-organization token, or exceeding request size limits).
     */
    case INVALID_REQUEST = 'invalid_request';
    /** Request credential was rejected. */
    case UNAUTHORIZED = 'unauthorized';
    /** ZanKMS is unreachable, could not unlock the key, or rate-limited the call (HTTP 429); retry later. */
    case UNAVAILABLE = 'unavailable';

    /** Maps an API error string to its CryptoFailure case, defaulting to UNAVAILABLE if unknown. */
    public static function ofRefusal(mixed $error): self
    {
        $failure = is_string($error) ? self::tryFrom($error) : null;
        $refusal =
            $failure !== null
            && $failure !== self::INVALID_REQUEST
            && $failure !== self::UNAUTHORIZED
            && $failure !== self::UNAVAILABLE;
        return $refusal ? $failure : self::UNAVAILABLE;
    }

    /**
     * Returns true if the caller must fix data or configuration before
     * retrying; false for key state or transient service issues.
     */
    public function isCallerMistake(): bool
    {
        return match ($this) {
            self::INVALID,
            self::CONTEXT_REQUIRED,
            self::WRONG_PURPOSE,
            self::WRONG_ALGORITHM,
            self::FORBIDDEN,
            self::INVALID_REQUEST,
                => true,
            self::DISABLED,
            self::PLAN_LIMIT,
            self::DEFAULT_KEY_PLAN_LIMIT,
            self::BILLING_UNAVAILABLE,
            self::UNAUTHORIZED,
            self::UNAVAILABLE,
                => false,
        };
    }
}

<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_enum;

use function is_string;

/**
 * Failure codes returned by ZanKMS or raised by the client. Cases matching API
 * error responses use the API's wire values.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum KmsFailureReason: string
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
     * multi-organization token, or exceeding request size limits). The
     * failure's `cause` names the fields ZanKMS refused.
     */
    case INVALID_REQUEST = 'invalid_request';
    /** Request credential was rejected. */
    case UNAUTHORIZED = 'unauthorized';
    /** ZanKMS is unreachable, could not unlock the key, or rate-limited the call (HTTP 429); retry later. */
    case UNAVAILABLE = 'unavailable';
    /**
     * ZanKMS refused with a reason this version of the client doesn't know.
     * The failure's `cause` holds the value as it came.
     */
    case UNKNOWN_REASON = 'unknown_reason';

    /**
     * Maps an API error string to its case, defaulting to UNAVAILABLE.
     *
     * @internal
     */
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
     * True when the caller has to change the request. False says nothing about
     * trying again: only UNAVAILABLE and BILLING_UNAVAILABLE may work later by
     * themselves, and for UNKNOWN_REASON the failure's `cause` says what was
     * refused. After UNAUTHORIZED the client doesn't repeat the call: it tells a
     * DroppableAccessTokenSource which token was refused, so a later call can
     * succeed with a new one, and any other source may return the same one.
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
            self::UNKNOWN_REASON,
                => false,
        };
    }
}

<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_enum;

use function is_string;

/**
 * Why ZanKMS gave no result: the error a refused request answers, or what
 * became of the call. The cases with an API error carry its name.
 */
enum CryptoFailure: string
{
    /** A tampered or malformed blob, or one that does not decrypt with the context given. */
    case INVALID = 'invalid';
    /** The blob was encrypted with a context and none was given. */
    case CONTEXT_REQUIRED = 'context_required';
    /** The key is not for this: encrypting with a signing key, or signing with an encryption key. */
    case WRONG_PURPOSE = 'wrong_purpose';
    /** The version that would sign has another algorithm than the one the caller expected, so nothing was signed. */
    case WRONG_ALGORITHM = 'wrong_algorithm';
    /** The caller may not use the key, or no such key or version exists. */
    case FORBIDDEN = 'forbidden';
    /** The key, its version or its organization is disabled. */
    case DISABLED = 'disabled';
    /** The organization is over its Free plan key limit; keys beyond the oldest allowed are decrypt and verify only until upgraded. */
    case PLAN_LIMIT = 'plan_limit';
    /** No key was named, and the organization's default key is one of those decrypt and verify only keys: name another key, or have the organization choose another default. */
    case DEFAULT_KEY_PLAN_LIMIT = 'default_key_plan_limit';
    /** The key is past the oldest allowed of an organization over the Free plan's limit, and its plan cannot be confirmed just now; asking again later may work. */
    case BILLING_UNAVAILABLE = 'billing_unavailable';
    /**
     * The whole call was refused as the caller sent it: a body the API
     * does not take, such as no key named by a token that may use several
     * organizations' keys, or one too large.
     */
    case INVALID_REQUEST = 'invalid_request';
    /** The call's credential was refused. */
    case UNAUTHORIZED = 'unauthorized';
    /** ZanKMS could not be reached, could not unlock the key, or refused the call for now (429, too many API items for the organization's plan); asking again later may work. */
    case UNAVAILABLE = 'unavailable';

    /** A refused request's failure: its error when the API names a known one, else unavailable. */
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
     * Whether the caller must change something, its data or its setup,
     * before asking again; the others are the key or the service, which
     * may work later.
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

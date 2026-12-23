<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use ZanHosting\ZanKms\_enum\Cipher;

/**
 * Plaintext values sharing a single data key (such as one database row's
 * encrypted columns) and the associated context bound to each value.
 */
final readonly class PlaintextEnvelope
{
    /** @param array<string, string> $plaintexts Name => plaintext. */
    private function __construct(
        public array $plaintexts,
        public ?string $context,
        public Cipher $cipher,
        public ?string $encryptedDataKey,
        public ?string $keyId,
    ) {}

    /**
     * Creates an envelope for a new row: generates a fresh data key for the
     * chosen cipher under `$keyId` (or the organization's default key).
     *
     * @param array<string, string> $plaintexts
     * @param string|null $context Associated context each value is bound to (for
     *     example, its row identifier). Values encrypted without a context can be
     *     transplanted to another row and still decrypt, so pass `null` only when
     *     no context applies.
     */
    public static function forNewRow(
        array $plaintexts,
        ?string $context,
        Cipher $cipher = Cipher::AES_256_GCM,
        ?string $keyId = null,
    ): self {
        return new self(
            plaintexts: $plaintexts,
            context: $context,
            cipher: $cipher,
            encryptedDataKey: null,
            keyId: $keyId,
        );
    }

    /**
     * Creates an envelope for updating an existing row using its stored data
     * key and cipher, containing only the plaintexts that changed.
     *
     * @param array<string, string> $plaintexts
     * @param string|null $context Associated context each value is bound to (for
     *     example, its row identifier). Values encrypted without a context can be
     *     transplanted to another row and still decrypt, so pass `null` only when
     *     no context applies.
     */
    public static function forExistingRow(
        array $plaintexts,
        string $encryptedDataKey,
        Cipher $cipher,
        ?string $context,
    ): self {
        return new self(
            plaintexts: $plaintexts,
            context: $context,
            cipher: $cipher,
            encryptedDataKey: $encryptedDataKey,
            keyId: null,
        );
    }
}

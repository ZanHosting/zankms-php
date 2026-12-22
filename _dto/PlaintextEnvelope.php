<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use ZanHosting\ZanKms\_enum\Cipher;

/**
 * Plaintexts that share one data key, such as one row's encrypted
 * columns, with the context bound to each of them.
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
     * A new row: a new data key is made for this cipher, under the ZanKMS
     * key named, or the organization's default key.
     *
     * @param array<string, string> $plaintexts
     * @param string|null $context What each value is bound to, such as the
     *     row it is stored in. A value stored without a context can be moved to another row and still decrypts there, so a caller names the context it binds to, and writes `null` only where it has none.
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
     * An existing row: its own data key and cipher, with only the
     * plaintexts that changed.
     *
     * @param array<string, string> $plaintexts
     * @param string|null $context What each value is bound to, such as the
     *     row it is stored in. A value stored without a context can be moved to another row and still decrypts there, so a caller names the context it binds to, and writes `null` only where it has none.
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

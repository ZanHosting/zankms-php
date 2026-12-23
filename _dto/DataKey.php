<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use SensitiveParameter;

/**
 * Data key returned by ZanKMS: the plaintext key for local encryption (never
 * persist it) and its encrypted form (store this and pass it back to
 * openDataKey()).
 */
final readonly class DataKey
{
    public function __construct(
        #[SensitiveParameter] public string $dataKey,
        public string $encryptedDataKey,
    ) {}

    /** Prevent the plaintext data key from leaking into logs or var_dump output. */
    public function __debugInfo(): array
    {
        return ['encryptedDataKey' => $this->encryptedDataKey];
    }
}

<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use SensitiveParameter;

/**
 * A data key ZanKMS made: the key itself, for the caller to encrypt with
 * where its data is and never to keep, and its encrypted form, which the
 * caller keeps and gives back to openDataKey() for the key.
 */
final readonly class DataKey
{
    public function __construct(
        #[SensitiveParameter] public string $dataKey,
        public string $encryptedDataKey,
    ) {}

    /** Never let a data key reach a log or a dump. */
    public function __debugInfo(): array
    {
        return ['encryptedDataKey' => $this->encryptedDataKey];
    }
}

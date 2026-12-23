<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_interface;

use SensitiveParameter;

/**
 * In-memory cache mapping encrypted data keys to their decrypted plaintext
 * keys so repeated reads avoid extra ZanKMS calls. Store keys in memory only:
 * never write them to disk or share the cache with another account, because a
 * data key decrypts everything encrypted under it.
 */
interface DataKeyCache
{
    public function get(string $encryptedDataKey): ?string;

    public function set(
        string $encryptedDataKey,
        #[SensitiveParameter] string $dataKey,
    ): void;
}

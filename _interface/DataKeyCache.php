<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_interface;

use SensitiveParameter;

/**
 * Where a client keeps the data keys it has opened or made, by their
 * encrypted form, so reading the same values again needs no call to
 * ZanKMS. How long is the caller's choice. Keep them in memory only: never
 * on disk, and never in a cache that another account can write to or read,
 * since a data key opens everything sealed under it.
 */
interface DataKeyCache
{
    public function get(string $encryptedDataKey): ?string;

    public function set(
        string $encryptedDataKey,
        #[SensitiveParameter] string $dataKey,
    ): void;
}

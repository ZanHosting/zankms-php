<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use SensitiveParameter;

/** The 32-byte secret ZanKMS decapsulated from an ML-KEM-1024 ciphertext, and the key version that decapsulated it. */
final readonly class SharedSecret
{
    public function __construct(
        #[SensitiveParameter] public string $sharedSecret,
        public string $keyVersionId,
    ) {}
}

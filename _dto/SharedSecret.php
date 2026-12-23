<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use SensitiveParameter;

/** 32-byte shared secret decapsulated from an ML-KEM-1024 ciphertext and the key version used. */
final readonly class SharedSecret
{
    public function __construct(
        #[SensitiveParameter] public string $sharedSecret,
        public string $keyVersionId,
    ) {}
}

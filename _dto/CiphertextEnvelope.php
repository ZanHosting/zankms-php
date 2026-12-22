<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use ZanHosting\ZanKms\_enum\Cipher;

/** Ciphertexts under one data key, with that key as stored and its cipher. */
final readonly class CiphertextEnvelope
{
    /** @param array<string, string> $ciphertexts Name => ciphertext. */
    public function __construct(
        public array $ciphertexts,
        public string $encryptedDataKey,
        public Cipher $cipher,
        public ?string $context = null,
    ) {}
}

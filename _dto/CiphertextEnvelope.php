<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

use ZanHosting\ZanKms\_enum\Cipher;

/** Ciphertexts sharing one data key, paired with the encrypted data key and cipher. */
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

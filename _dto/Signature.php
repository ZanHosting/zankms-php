<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

/**
 * Signature returned by ZanKMS along with the signing key version and its
 * standard algorithm name (Ed25519, ML-DSA-44, ML-DSA-65, or ML-DSA-87).
 * Key rotation can switch algorithms, so verifiers need this field.
 */
final readonly class Signature
{
    public function __construct(
        public string $signature,
        public string $keyVersionId,
        public string $algorithm,
    ) {}
}

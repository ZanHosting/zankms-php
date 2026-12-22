<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

/**
 * A signature ZanKMS made, the key version that made it, and that
 * version's algorithm as the standard names it (Ed25519, ML-DSA-44,
 * ML-DSA-65 or ML-DSA-87): a rotation can move a key to another
 * algorithm, so a verifier needs to know which one this signature is.
 */
final readonly class Signature
{
    public function __construct(
        public string $signature,
        public string $keyVersionId,
        public string $algorithm,
    ) {}
}

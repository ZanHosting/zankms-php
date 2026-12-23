<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

/**
 * Enabled version of a signing or ML-KEM-1024 key: its PEM-encoded public key,
 * standard algorithm name (Ed25519, ML-DSA-44, ML-DSA-65, ML-DSA-87, or
 * ML-KEM-1024), and whether it is the active version used when none is specified.
 */
final readonly class PublicKey
{
    public function __construct(
        public string $keyVersionId,
        public string $algorithm,
        public string $pem,
        public bool $active,
    ) {}
}

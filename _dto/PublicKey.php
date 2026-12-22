<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_dto;

/**
 * One enabled version of a signing or ML-KEM-1024 key: its public key as
 * PEM, its algorithm as the standard names it (Ed25519, ML-DSA-44,
 * ML-DSA-65, ML-DSA-87 or ML-KEM-1024), and whether requests that name no
 * version use it.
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

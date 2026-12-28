<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_enum;

use SensitiveParameter;
use function random_bytes;
use function sodium_crypto_aead_aegis128l_decrypt;
use function sodium_crypto_aead_aegis128l_encrypt;
use function sodium_crypto_aead_aegis256_decrypt;
use function sodium_crypto_aead_aegis256_encrypt;
use function sodium_crypto_aead_aes256gcm_decrypt;
use function sodium_crypto_aead_aes256gcm_encrypt;
use function sodium_crypto_aead_aes256gcm_is_available;
use function strlen;
use function substr;
use const SODIUM_CRYPTO_AEAD_AEGIS128L_ABYTES;
use const SODIUM_CRYPTO_AEAD_AEGIS128L_NPUBBYTES;
use const SODIUM_CRYPTO_AEAD_AEGIS256_ABYTES;
use const SODIUM_CRYPTO_AEAD_AEGIS256_NPUBBYTES;
use const SODIUM_CRYPTO_AEAD_AES256GCM_ABYTES;
use const SODIUM_CRYPTO_AEAD_AES256GCM_NPUBBYTES;

/**
 * AEAD cipher identifiers stored in ZanKMS ciphertext blobs and database
 * records. All three ciphers run through libsodium.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum Cipher: int
{
    case AES_256_GCM = 1;
    case AEGIS_128L = 2;
    case AEGIS_256 = 3;

    /**
     * Blob header layout: 8-byte key version ID, 2-byte cipher ID, and 1-byte context_used flag.
     *
     * @internal
     */
    public const int BLOB_HEADER_BYTES = 11;

    /** @return positive-int */
    public function keyLength(): int
    {
        return match ($this) {
            self::AES_256_GCM, self::AEGIS_256 => 32,
            self::AEGIS_128L => 16,
        };
    }

    /** @return 12|16|32 */
    public function nonceLength(): int
    {
        return match ($this) {
            self::AES_256_GCM => SODIUM_CRYPTO_AEAD_AES256GCM_NPUBBYTES,
            self::AEGIS_128L => SODIUM_CRYPTO_AEAD_AEGIS128L_NPUBBYTES,
            self::AEGIS_256 => SODIUM_CRYPTO_AEAD_AEGIS256_NPUBBYTES,
        };
    }

    /** @return positive-int */
    public function tagLength(): int
    {
        return match ($this) {
            self::AES_256_GCM => SODIUM_CRYPTO_AEAD_AES256GCM_ABYTES,
            self::AEGIS_128L => SODIUM_CRYPTO_AEAD_AEGIS128L_ABYTES,
            self::AEGIS_256 => SODIUM_CRYPTO_AEAD_AEGIS256_ABYTES,
        };
    }

    /** Overhead added to the plaintext in a ciphertext blob (header + nonce + auth tag). */
    public function blobOverhead(): int
    {
        return self::BLOB_HEADER_BYTES
            + $this->nonceLength()
            + $this->tagLength();
    }

    /** Returns true if this host supports the cipher (libsodium AES-256-GCM requires hardware AES). */
    public function isAvailable(): bool
    {
        return $this !== self::AES_256_GCM
            || sodium_crypto_aead_aes256gcm_is_available();
    }

    /** Encrypts `$plaintext` with the caller-supplied nonce and returns ciphertext followed by the auth tag. */
    public function encrypt(
        #[SensitiveParameter] string $plaintext,
        string $associatedData,
        string $nonce,
        #[SensitiveParameter] string $key,
    ): string {
        return match ($this) {
            self::AES_256_GCM => sodium_crypto_aead_aes256gcm_encrypt(
                $plaintext,
                $associatedData,
                $nonce,
                $key,
            ),
            self::AEGIS_128L => sodium_crypto_aead_aegis128l_encrypt(
                $plaintext,
                $associatedData,
                $nonce,
                $key,
            ),
            self::AEGIS_256 => sodium_crypto_aead_aegis256_encrypt(
                $plaintext,
                $associatedData,
                $nonce,
                $key,
            ),
        };
    }

    /** Decrypts and authenticates `$ciphertext`, returning null if the tag or associated data fails. */
    public function decrypt(
        string $ciphertext,
        string $associatedData,
        string $nonce,
        #[SensitiveParameter] string $key,
    ): ?string {
        $plaintext = match ($this) {
            self::AES_256_GCM => sodium_crypto_aead_aes256gcm_decrypt(
                $ciphertext,
                $associatedData,
                $nonce,
                $key,
            ),
            self::AEGIS_128L => sodium_crypto_aead_aegis128l_decrypt(
                $ciphertext,
                $associatedData,
                $nonce,
                $key,
            ),
            self::AEGIS_256 => sodium_crypto_aead_aegis256_decrypt(
                $ciphertext,
                $associatedData,
                $nonce,
                $key,
            ),
        };
        return $plaintext === false ? null : $plaintext;
    }

    /**
     * Encrypts a single value locally using a data key and a random nonce,
     * returning `nonce || ciphertext || tag`. Each data key encrypts only a
     * small number of values so random nonces do not collide.
     */
    public function encryptValue(
        #[SensitiveParameter] string $plaintext,
        #[SensitiveParameter] string $dataKey,
        string $context,
    ): string {
        $nonce = random_bytes($this->nonceLength());
        return $nonce
            . $this->encrypt(
                plaintext: $plaintext,
                associatedData: $context,
                nonce: $nonce,
                key: $dataKey,
            );
    }

    /** Decrypts a value produced by encryptValue(), or returns null if authentication fails. */
    public function decryptValue(
        string $ciphertext,
        #[SensitiveParameter] string $dataKey,
        string $context,
    ): ?string {
        $nonceLength = $this->nonceLength();
        if (strlen($ciphertext) < $nonceLength + $this->tagLength()) {
            return null;
        }
        return $this->decrypt(
            ciphertext: substr($ciphertext, $nonceLength),
            associatedData: $context,
            nonce: substr($ciphertext, 0, $nonceLength),
            key: $dataKey,
        );
    }
}

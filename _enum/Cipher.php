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
 * A cipher, by the value ZanKMS's ciphertext blob and every stored
 * record carry: the one a ZanKMS key wraps with, or the one a data key
 * encrypts with where the data is. All three run through Sodium.
 */
enum Cipher: int
{
    case AES_256_GCM = 1;
    case AEGIS_128L = 2;
    case AEGIS_256 = 3;

    /** ZanKMS's ciphertext blob starts with its key version's ID (8 bytes), cipher (2) and context_used (1). */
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

    /** What a ciphertext blob adds to its plaintext under this cipher: its header, nonce and check. */
    public function blobOverhead(): int
    {
        return self::BLOB_HEADER_BYTES
            + $this->nonceLength()
            + $this->tagLength();
    }

    /** Whether this machine runs it: Sodium's AES-256-GCM needs AES instructions. */
    public function isAvailable(): bool
    {
        return $this !== self::AES_256_GCM
            || sodium_crypto_aead_aes256gcm_is_available();
    }

    /** The plaintext encrypted, followed by its tag; the nonce is the caller's. */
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

    /** The plaintext, or null when the ciphertext, its tag or the associated data do not match. */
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
     * One value encrypted where the data is, under a data key of this
     * cipher: a random nonce, then the ciphertext and its tag. A data key
     * encrypts a handful of values, so a random nonce never repeats.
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

    /** A value encryptValue() made, or null when it does not open under this key and context. */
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

<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms;

use InvalidArgumentException;
use SensitiveParameter;
use ZanHosting\ZanCurl\_enum\CurlRequestType;
use ZanHosting\ZanCurl\_interface\AccessTokenSource;
use ZanHosting\ZanCurl\_interface\DroppableAccessTokenSource;
use ZanHosting\ZanCurl\ZanCurl;
use ZanHosting\ZanKms\_dto\CiphertextEnvelope;
use ZanHosting\ZanKms\_dto\DataKey;
use ZanHosting\ZanKms\_dto\KmsFailure;
use ZanHosting\ZanKms\_dto\PlaintextEnvelope;
use ZanHosting\ZanKms\_dto\PublicKey;
use ZanHosting\ZanKms\_dto\SharedSecret;
use ZanHosting\ZanKms\_dto\Signature;
use ZanHosting\ZanKms\_enum\ApiOperation;
use ZanHosting\ZanKms\_enum\ApiVersion;
use ZanHosting\ZanKms\_enum\Cipher;
use ZanHosting\ZanKms\_enum\CryptoFailure;
use ZanHosting\ZanKms\_exception\ZanKmsException;
use ZanHosting\ZanKms\_interface\DataKeyCache;
use ZanHosting\ZanUtils\ZanUtils;
use function array_chunk;
use function array_is_list;
use function array_keys;
use function array_map;
use function array_unique;
use function array_values;
use function base64_decode;
use function base64_encode;
use function count;
use function ctype_digit;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function pack;
use function rtrim;
use function str_starts_with;
use function strlen;
use function strtolower;
use function substr;
use function unpack;
use const CURLOPT_CONNECTTIMEOUT;
use const CURLOPT_TIMEOUT;

/**
 * ZanKMS's PHP client. Data is encrypted where it is: ZanKMS only makes
 * and opens data keys, so a plaintext never leaves the caller and its
 * size is not limited by the API. encrypt() and decrypt() handle one
 * value as one ciphertext blob; encryptMany() and decryptMany() handle
 * envelopes, many values under each data key, with one call to ZanKMS
 * for all of them. generateDataKey() and openDataKey() hand a caller a
 * data key itself, for data it encrypts in a form of its own. sign() and publicKeys() use an organization's signing
 * keys.
 */
final readonly class ZanKmsClient
{
    /** encrypt() gives values up to this size AES-256-GCM, for its small overhead, and larger ones AEGIS-256, for its speed. */
    private const int SMALL_VALUE_BYTES = 1024;

    /** The most requests the API takes in one call. */
    private const int MAX_REQUESTS = 100;

    /**
     * How deeply an answer nests, as JSON decoding counts it: public_key's
     * is deepest, the answer, its results, one result, its public keys,
     * one key, and the key's values.
     */
    private const int ANSWER_DEPTH = 6;

    /** encrypt()'s one value, by the name an envelope gives it. */
    private const string VALUE = 'value';

    /** The wire names the ZanKMS API declares. */
    private const string REQUESTS = 'requests';
    private const string RESULTS = 'results';
    private const string STATUS = 'status';
    private const string KEY_ID = 'key_id';
    private const string LENGTH = 'length';
    private const string PLAINTEXT = 'plaintext';
    private const string CIPHERTEXT_BLOB = 'ciphertext_blob';
    private const string KEY_VERSION_ID = 'key_version_id';
    private const string MESSAGE = 'message';
    private const string SIGNATURE = 'signature';
    private const string SIGNATURE_ALGORITHM = 'signature_algorithm';
    private const string PUBLIC_KEYS = 'public_keys';
    private const string PUBLIC_KEY = 'public_key';
    private const string ACTIVE = 'active';
    private const string ALGORITHM = 'algorithm';
    private const string KEM_CIPHERTEXT = 'kem_ciphertext';
    private const string SHARED_SECRET = 'shared_secret';
    private const string ERROR = 'error';
    private const string NOT_WELL_FORMED = 'an answer that was not well formed';

    /** One connection for every call this client makes. */
    private ZanCurl $curl;

    /**
     * @param AccessTokenSource $tokens Where each call's bearer credential
     *     comes from: an access token for ZanKMS's API, kept fresh, or a
     *     static key.
     * @param DataKeyCache|null $cache Where opened and new data keys are
     *     kept, so values read again need no call; none keeps nothing.
     */
    public function __construct(
        private string $endpoint,
        private AccessTokenSource $tokens,
        private ?DataKeyCache $cache = null,
        /** Whether the addresses it reaches (the issuer, the endpoint) must be public: true unless you pass false, for an issuer or endpoint of your own at an internal address. */ private bool $publicAddressesOnly = true,
    ) {
        if (!str_starts_with(strtolower($this->endpoint), 'https://')) {
            throw new InvalidArgumentException(
                message: 'ZanKMS endpoint must use HTTPS.',
            );
        }
        $this->curl = new ZanCurl();
    }

    /** Unavailable, with why. */
    private function unavailable(string $cause): KmsFailure
    {
        return new KmsFailure(
            failure: CryptoFailure::UNAVAILABLE,
            cause: $cause,
        );
    }

    /**
     * One value as one ciphertext blob: [data cipher 2][encrypted data
     * key][nonce][ciphertext and tag]. With no cipher given, values up to
     * 1 KB take AES-256-GCM and larger ones AEGIS-256; each value has its
     * own data key, so one key never serves two ciphers.
     *
     * @param string|null $context What the value is bound to, such as the
     *     row and column it is stored in, which it only decrypts under.
     *     A value stored without a context can be moved to another row and still decrypts there, so a caller names the context it binds to, and writes `null` only where it has none.
     *
     * @throws ZanKmsException
     */
    public function encrypt(
        #[SensitiveParameter] string $plaintext,
        ?string $context,
        ?Cipher $cipher = null,
        ?string $keyId = null,
    ): string {
        $small =
            strlen($plaintext) <= self::SMALL_VALUE_BYTES
            && Cipher::AES_256_GCM->isAvailable();
        $cipher ??= $small ? Cipher::AES_256_GCM : Cipher::AEGIS_256;
        $result = $this->encryptMany([
            PlaintextEnvelope::forNewRow(
                plaintexts: [self::VALUE => $plaintext],
                context: $context,
                cipher: $cipher,
                keyId: $keyId,
            ),
        ])[0];
        if ($result instanceof KmsFailure) {
            throw new ZanKmsException(
                failure: $result->failure,
                cause: $result->cause,
            );
        }
        return (
            pack('n', $cipher->value)
                . $result->encryptedDataKey
                . $result->ciphertexts[self::VALUE]
        );
    }

    /**
     * @param string|null $context What the value was bound to when it was
     *     encrypted. Named by the caller, so a missing context is a choice
     *     that shows in the code, not a default.
     *
     * @throws ZanKmsException
     */
    public function decrypt(
        string $ciphertextBlob,
        ?string $context,
    ): string {
        $cipher = strlen($ciphertextBlob) >= 2 + Cipher::BLOB_HEADER_BYTES
            ? Cipher::tryFrom(unpack('n', $ciphertextBlob)[1])
            : null;
        $keyCipher = $cipher === null
            ? null
            : Cipher::tryFrom(
                unpack('n', $ciphertextBlob, 2 + 8)[1],
            );
        if ($cipher === null || $keyCipher === null) {
            throw new ZanKmsException(failure: CryptoFailure::INVALID);
        }
        $keyLength =
            Cipher::BLOB_HEADER_BYTES
            + $keyCipher->nonceLength()
            + $cipher->keyLength()
            + $keyCipher->tagLength();
        if (strlen($ciphertextBlob) < 2 + $keyLength) {
            throw new ZanKmsException(failure: CryptoFailure::INVALID);
        }
        $result = $this->decryptMany([
            new CiphertextEnvelope(
                ciphertexts: [
                    self::VALUE => substr($ciphertextBlob, 2 + $keyLength),
                ],
                encryptedDataKey: substr($ciphertextBlob, 2, $keyLength),
                cipher: $cipher,
                context: $context,
            ),
        ])[0];
        if ($result instanceof KmsFailure) {
            throw new ZanKmsException(
                failure: $result->failure,
                cause: $result->cause,
            );
        }
        return $result->plaintexts[self::VALUE];
    }

    /**
     * A message signed by the version named, or the key's active version,
     * with the version that signed and its algorithm. With
     * `$expectedAlgorithm` (Ed25519, ML-DSA-44, ML-DSA-65 or ML-DSA-87, as
     * PublicKey::$algorithm names them), ZanKMS signs only when that
     * version has that algorithm, and the failure is WRONG_ALGORITHM
     * otherwise: for a program whose verifiers handle one algorithm, after
     * a rotation may have moved the key to another.
     *
     * @throws ZanKmsException
     */
    public function sign(
        string $message,
        ?string $keyId = null,
        ?string $keyVersionId = null,
        ?string $expectedAlgorithm = null,
    ): Signature {
        [$signature, $signedBy, $result] = $this->versionedCall(
            operation: ApiOperation::SIGN,
            given: self::MESSAGE,
            value: $message,
            answered: self::SIGNATURE,
            keyId: $keyId,
            keyVersionId: $keyVersionId,
            expected: $expectedAlgorithm === null
                ? []
                : [self::SIGNATURE_ALGORITHM => $expectedAlgorithm],
        );
        $algorithm = $result[self::SIGNATURE_ALGORITHM] ?? null;
        if (!is_string($algorithm)) {
            throw new ZanKmsException(
                failure: CryptoFailure::UNAVAILABLE,
                cause: self::NOT_WELL_FORMED,
            );
        }
        // A ZanKMS from before the expected algorithm ignores it, so the answer is held to it here too.
        $unexpected =
            $expectedAlgorithm !== null
            && $algorithm !== $expectedAlgorithm;
        if ($unexpected) {
            throw new ZanKmsException(failure: CryptoFailure::WRONG_ALGORITHM);
        }
        return new Signature(
            signature: $signature,
            keyVersionId: $signedBy,
            algorithm: $algorithm,
        );
    }

    /**
     * The 32-byte shared secret of an ML-KEM-1024 ciphertext (1,568 bytes,
     * which a sender made with the key's public key), decapsulated by the
     * version named or the key's active one, with the version that did it.
     * A ciphertext that was changed, or made for another key, gives another
     * secret and no failure (FIPS 203's implicit rejection).
     *
     * @throws ZanKmsException
     */
    public function decapsulate(
        string $kemCiphertext,
        ?string $keyId = null,
        ?string $keyVersionId = null,
    ): SharedSecret {
        [$sharedSecret, $decapsulatedBy] = $this->versionedCall(
            operation: ApiOperation::DECAPSULATE,
            given: self::KEM_CIPHERTEXT,
            value: $kemCiphertext,
            answered: self::SHARED_SECRET,
            keyId: $keyId,
            keyVersionId: $keyVersionId,
        );
        return new SharedSecret(
            sharedSecret: $sharedSecret,
            keyVersionId: $decapsulatedBy,
        );
    }

    /**
     * One request of an operation that names a key or a version and
     * answers one value with the version that made it: signing and
     * decapsulating.
     *
     * @param array<string, string> $expected Further fields of the
     *     request, such as the algorithm a signature is expected in.
     *
     * @return array{string, string, array<string, mixed>} the value
     *     answered, the version, and the whole result for its other fields
     * @throws ZanKmsException
     */
    private function versionedCall(
        ApiOperation $operation,
        string $given,
        #[SensitiveParameter] string $value,
        string $answered,
        ?string $keyId,
        ?string $keyVersionId,
        array $expected = [],
    ): array {
        $request = [$given => base64_encode($value)] + $expected;
        if ($keyId !== null) {
            $request[self::KEY_ID] = $keyId;
        }
        if ($keyVersionId !== null) {
            $request[self::KEY_VERSION_ID] = $keyVersionId;
        }
        $result = $this->call(
            operation: $operation,
            requests: [$request],
            answered: [$answered],
        )[0];
        if ($result instanceof KmsFailure) {
            throw new ZanKmsException(
                failure: $result->failure,
                cause: $result->cause,
            );
        }
        $by = $result[self::KEY_VERSION_ID] ?? null;
        if (!is_string($by) || !ctype_digit($by)) {
            throw new ZanKmsException(
                failure: CryptoFailure::UNAVAILABLE,
                cause: self::NOT_WELL_FORMED,
            );
        }
        return [$result[$answered], $by, $result];
    }

    /**
     * Every enabled version of a signing or ML-KEM-1024 key, oldest first:
     * the key named, or the one whose version is named.
     *
     * @return list<PublicKey>
     * @throws ZanKmsException
     */
    public function publicKeys(
        ?string $keyId = null,
        ?string $keyVersionId = null,
    ): array {
        $request = [];
        if ($keyId !== null) {
            $request[self::KEY_ID] = $keyId;
        }
        if ($keyVersionId !== null) {
            $request[self::KEY_VERSION_ID] = $keyVersionId;
        }
        $result = $this->call(
            operation: ApiOperation::PUBLIC_KEY,
            requests: [$request],
            answered: [],
        )[0];
        if ($result instanceof KmsFailure) {
            throw new ZanKmsException(
                failure: $result->failure,
                cause: $result->cause,
            );
        }
        $lines = $result[self::PUBLIC_KEYS] ?? null;
        $publicKeys = [];
        foreach (is_array($lines) && array_is_list($lines) ? $lines : [null] as $line) {
            $versionId = is_array($line)
                ? $line[self::KEY_VERSION_ID] ?? null
                : null;
            $pem = is_array($line) ? $line[self::PUBLIC_KEY] ?? null : null;
            $active = is_array($line) ? $line[self::ACTIVE] ?? null : null;
            $algorithm = is_array($line)
                ? $line[self::ALGORITHM] ?? null
                : null;
            $wellFormed =
                is_string($versionId)
                && ctype_digit($versionId)
                && is_string($algorithm)
                && is_string($pem)
                && is_bool($active);
            if (!$wellFormed) {
                throw new ZanKmsException(
                    failure: CryptoFailure::UNAVAILABLE,
                    cause: self::NOT_WELL_FORMED,
                );
            }
            $publicKeys[] = new PublicKey(
                keyVersionId: $versionId,
                algorithm: $algorithm,
                pem: $pem,
                active: $active,
            );
        }
        return $publicKeys;
    }

    /**
     * A new data key for this cipher, under the ZanKMS key named or the
     * organization's default key, with its encrypted form: for data the
     * caller encrypts itself in a form of its own, such as a file in
     * chunks, under one key it keeps encrypted and opens again with
     * openDataKey(). One generate_data_key call; the key is kept in the
     * cache. Why ZanKMS made none, otherwise.
     */
    public function generateDataKey(
        Cipher $cipher,
        ?string $keyId = null,
    ): DataKey|KmsFailure {
        [$dataKey, $encryptedDataKey] = $this->generateDataKeys(envelopes: [
            // Only a data key is made here; nothing is encrypted, so there
            // is no value to bind to a context.
            PlaintextEnvelope::forNewRow(
                plaintexts: [],
                context: null,
                cipher: $cipher,
                keyId: $keyId,
            ),
        ])[0];
        if ($dataKey instanceof KmsFailure) {
            return $dataKey;
        }
        if (strlen($dataKey) !== $cipher->keyLength()) {
            return new KmsFailure(failure: CryptoFailure::INVALID);
        }
        return new DataKey(
            dataKey: $dataKey,
            encryptedDataKey: $encryptedDataKey,
        );
    }

    /**
     * The data key an encrypted data key holds (generateDataKey()): from
     * the cache, or opened by one decrypt call and kept there. Why ZanKMS
     * did not open it, otherwise.
     */
    public function openDataKey(string $encryptedDataKey): string|KmsFailure
    {
        return $this->openDataKeys(
            encryptedDataKeys: [$encryptedDataKey],
        )[0];
    }

    /**
     * Each envelope's plaintexts encrypted under its data key: new rows'
     * keys made in one generate_data_key call, existing rows' keys opened
     * in one decrypt call (or found in the cache), every value then
     * encrypted here. An existing row whose key ZanKMS refuses, or whose
     * key does not fit its cipher, comes back as a KmsFailure in its
     * place.
     *
     * @param list<PlaintextEnvelope> $envelopes
     *
     * @return list<CiphertextEnvelope|KmsFailure>
     */
    public function encryptMany(array $envelopes): array
    {
        $generate = [];
        $existing = [];
        foreach ($envelopes as $index => $envelope) {
            if ($envelope->encryptedDataKey === null) {
                $generate[$index] = $envelope;
            } else {
                $existing[$index] = $envelope->encryptedDataKey;
            }
        }
        $made = $this->generateDataKeys(envelopes: $generate);
        $opened = $this->openDataKeys(encryptedDataKeys: $existing);
        $results = [];
        foreach ($envelopes as $index => $envelope) {
            [$dataKey, $encryptedDataKey] = $made[$index] ?? [
                $opened[$index],
                $envelope->encryptedDataKey,
            ];
            if ($dataKey instanceof KmsFailure) {
                $results[] = $dataKey;
                continue;
            }
            if (strlen($dataKey) !== $envelope->cipher->keyLength()) {
                $results[] = new KmsFailure(
                    failure: CryptoFailure::INVALID,
                );
                continue;
            }
            $ciphertexts = [];
            foreach ($envelope->plaintexts as $name => $plaintext) {
                $ciphertexts[$name] = $envelope->cipher->encryptValue(
                    plaintext: $plaintext,
                    dataKey: $dataKey,
                    context: $envelope->context ?? '',
                );
            }
            $results[] = new CiphertextEnvelope(
                ciphertexts: $ciphertexts,
                encryptedDataKey: $encryptedDataKey,
                cipher: $envelope->cipher,
                context: $envelope->context,
            );
        }
        return $results;
    }

    /**
     * Each envelope's ciphertexts decrypted: every data key opened in one
     * decrypt call (or found in the cache), every value then decrypted
     * here. An envelope whose key ZanKMS refuses, or with a value that
     * does not open under its key and context, comes back as an
     * KmsFailure in its place.
     *
     * @param list<CiphertextEnvelope> $envelopes
     *
     * @return list<PlaintextEnvelope|KmsFailure>
     */
    public function decryptMany(array $envelopes): array
    {
        $opened = $this->openDataKeys(
            encryptedDataKeys: array_map(
                static fn(
                    CiphertextEnvelope $envelope,
                ): string => $envelope->encryptedDataKey,
                $envelopes,
            ),
        );
        $results = [];
        foreach ($envelopes as $index => $envelope) {
            $dataKey = $opened[$index];
            if ($dataKey instanceof KmsFailure) {
                $results[] = $dataKey;
                continue;
            }
            $plaintexts = [];
            foreach ($envelope->ciphertexts as $name => $ciphertext) {
                $plaintext = strlen($dataKey) === $envelope->cipher->keyLength()
                    ? $envelope->cipher->decryptValue(
                        ciphertext: $ciphertext,
                        dataKey: $dataKey,
                        context: $envelope->context ?? '',
                    ) : null;
                if ($plaintext === null) {
                    $results[] = new KmsFailure(
                        failure: CryptoFailure::INVALID,
                    );
                    continue 2;
                }
                $plaintexts[$name] = $plaintext;
            }
            $results[] = PlaintextEnvelope::forExistingRow(
                plaintexts: $plaintexts,
                encryptedDataKey: $envelope->encryptedDataKey,
                cipher: $envelope->cipher,
                context: $envelope->context,
            );
        }
        return $results;
    }

    /**
     * New data keys, each with its encrypted form, by the index given.
     *
     * @param array<int, PlaintextEnvelope> $envelopes
     *
     * @return array<int, array{0: string|KmsFailure, 1: string}>
     */
    private function generateDataKeys(array $envelopes): array
    {
        $requests = [];
        foreach ($envelopes as $index => $envelope) {
            // Left out, key_id means the organization's default key.
            $requests[$index] = $envelope->keyId === null
                ? [
                    self::LENGTH => $envelope->cipher->keyLength(),
                ]
                : [
                    self::KEY_ID => $envelope->keyId,
                    self::LENGTH => $envelope->cipher->keyLength(),
                ];
        }
        $made = [];
        foreach ($this->call(
            operation: ApiOperation::GENERATE_DATA_KEY,
            requests: $requests,
            answered: [self::PLAINTEXT, self::CIPHERTEXT_BLOB],
        ) as $index => $result) {
            if ($result instanceof KmsFailure) {
                $made[$index] = [$result, ''];
                continue;
            }
            $this->cache?->set(
                encryptedDataKey: $result[self::CIPHERTEXT_BLOB],
                dataKey: $result[self::PLAINTEXT],
            );
            $made[$index] = [
                $result[self::PLAINTEXT],
                $result[self::CIPHERTEXT_BLOB],
            ];
        }
        return $made;
    }

    /**
     * The data keys these encrypted data keys hold, by the index given:
     * from the cache, or opened in one decrypt call, each once.
     *
     * @param array<int, string> $encryptedDataKeys
     *
     * @return array<int, string|KmsFailure>
     */
    private function openDataKeys(array $encryptedDataKeys): array
    {
        $opened = [];
        $asked = [];
        $requests = [];
        foreach (array_unique($encryptedDataKeys) as $encryptedDataKey) {
            $cached = $this->cache?->get(encryptedDataKey: $encryptedDataKey);
            if ($cached !== null) {
                $opened[$encryptedDataKey] = $cached;
            } else {
                $asked[] = $encryptedDataKey;
                $requests[] = [
                    self::CIPHERTEXT_BLOB => base64_encode($encryptedDataKey),
                ];
            }
        }
        foreach ($this->call(
            operation: ApiOperation::DECRYPT,
            requests: $requests,
            answered: [self::PLAINTEXT],
        ) as $index => $result) {
            $encryptedDataKey = $asked[$index];
            if (!$result instanceof KmsFailure) {
                $this->cache?->set(
                    encryptedDataKey: $encryptedDataKey,
                    dataKey: $result[self::PLAINTEXT],
                );
                $result = $result[self::PLAINTEXT];
            }
            $opened[$encryptedDataKey] = $result;
        }
        $byIndex = [];
        foreach ($encryptedDataKeys as $index => $encryptedDataKey) {
            $byIndex[$index] = $opened[$encryptedDataKey];
        }
        return $byIndex;
    }

    /**
     * The requests posted in calls of at most MAX_REQUESTS, and each one's
     * result by the index given: the byte fields named, decoded, or why
     * there are none. A failed call, or an answer that is not one
     * well-formed result per request, fails every request it carried.
     *
     * @param array<int, array<string, string|int|null>> $requests
     * @param list<string> $answered The byte fields an OK result carries.
     *
     * @return array<int, array<string, mixed>|KmsFailure>
     */
    private function call(
        ApiOperation $operation,
        array $requests,
        array $answered,
    ): array {
        $results = [];
        foreach (array_chunk($requests, self::MAX_REQUESTS, true) as $chunk) {
            $answer = $this->post(
                operation: $operation,
                requests: array_values($chunk),
            );
            $indexes = array_keys($chunk);
            foreach ($indexes as $position => $index) {
                $results[$index] = $answer instanceof KmsFailure
                    ? $answer
                    : $this->result(
                        result: $answer[$position],
                        answered: $answered,
                    );
            }
        }
        return $results;
    }

    /**
     * One call: the requests as JSON, and the answer's results, one per
     * request, or why the call failed: a 401 as unauthorized, another
     * refusal of the call as sent, such as a 400 or a 413, as an invalid
     * request, and a 429 (too many API items for the organization's plan), a 5xx or
     * no answer as unavailable, which asking again later may pass.
     *
     * @param list<array<string, string|int|null>> $requests
     *
     * @return list<mixed>|KmsFailure
     */
    private function post(
        ApiOperation $operation,
        array $requests,
    ): array|KmsFailure {
        $token = $this->tokens->accessToken();
        if ($token === null) {
            return $this->unavailable(cause: 'no machine token');
        }
        $response = $this->curl->sendRequest(
            url: rtrim($this->endpoint, '/')
                . '/'
                . ApiVersion::V1->value
                . '/'
                . $operation->value,
            requestType: CurlRequestType::POST_JSON,
            postFields: [self::REQUESTS => $requests],
            customOptions: [
                CURLOPT_CONNECTTIMEOUT => 3,
                CURLOPT_TIMEOUT => 15,
            ],
            customHeaders: [
                'Accept' => 'application/json',
                'Authorization' => 'Bearer ' . $token,
            ],
            publicDestinationOnly: $this->publicAddressesOnly,
        );
        $status = $response->httpStatusCode;
        if ($status === 401) {
            if ($this->tokens instanceof DroppableAccessTokenSource) {
                $this->tokens->dropRefused(token: $token);
            }
            return new KmsFailure(failure: CryptoFailure::UNAUTHORIZED);
        }
        // A 429 refuses the call for its organization's rate or allowance, not for how it was sent: like an outage, it passes once the limit's window does.
        $refusedAsSent = $status >= 400 && $status < 500 && $status !== 429;
        if ($refusedAsSent) {
            return new KmsFailure(failure: CryptoFailure::INVALID_REQUEST);
        }
        if ($status !== 200) {
            return $this->unavailable(
                cause: match (true) {
                    $status === 0 => $response->timedOut
                        ? "no answer, timed out: {$response->errorMessage}"
                        : "no answer: {$response->errorMessage}",
                    $status === 429 => '429, the organization\'s limit for now',
                    default => "status {$status}",
                },
            );
        }
        $answer = ZanUtils::decodeJsonArray(
            json: $response->body,
            depth: self::ANSWER_DEPTH,
        );
        $results = $answer[self::RESULTS] ?? null;
        $wellFormed =
            is_array($results)
            && array_is_list($results)
            && count($results) === count($requests);
        return $wellFormed
            ? $results
            : $this->unavailable(cause: self::NOT_WELL_FORMED);
    }

    /**
     * One result: as answered, its byte fields decoded, when it is OK;
     * else why not. A result that is neither is treated as ZanKMS being
     * unavailable. Its other fields are the caller's to check.
     *
     * @param list<string> $answered
     *
     * @return array<string, mixed>|KmsFailure
     */
    private function result(mixed $result, array $answered): array|KmsFailure
    {
        $status = is_array($result) ? $result[self::STATUS] ?? null : null;
        if ($status !== 200) {
            $refusal = CryptoFailure::ofRefusal(
                error: is_array($result) ? $result[self::ERROR] ?? null : null,
            );
            return $refusal === CryptoFailure::UNAVAILABLE
                ? $this->unavailable(
                    cause: 'the item answered ' . (is_int($status) ? "status {$status}" : 'without a status'),
                )
                : new KmsFailure(failure: $refusal);
        }
        $decoded = $result;
        foreach ($answered as $field) {
            $bytes = is_string($result[$field] ?? null)
                ? base64_decode(
                    $result[$field],
                    true,
                ) : false;
            if ($bytes === false) {
                return $this->unavailable(
                    cause: self::NOT_WELL_FORMED,
                );
            }
            $decoded[$field] = $bytes;
        }
        return $decoded;
    }
}

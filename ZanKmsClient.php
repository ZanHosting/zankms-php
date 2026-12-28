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
use ZanHosting\ZanKms\_enum\KmsFailureReason;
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
use function implode;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function pack;
use function preg_match;
use function rtrim;
use function str_starts_with;
use function strlen;
use function strrpos;
use function strtolower;
use function substr;
use function unpack;
use const CURLOPT_CONNECTTIMEOUT;
use const CURLOPT_TIMEOUT;

/**
 * PHP client for ZanKMS. Data is encrypted locally: ZanKMS only generates
 * and opens data keys, so plaintext never leaves the caller and payload size
 * is not limited by the API. `encrypt()` and `decrypt()` handle a single value
 * blob; `encryptMany()` and `decryptMany()` batch envelopes (multiple values
 * per data key) into one API call. `generateDataKey()` and `openDataKey()`
 * return raw data keys for custom encryption formats. `sign()` and
 * `publicKeys()` use an organization's signing keys.
 */
final readonly class ZanKmsClient
{
    /** `encrypt()` defaults to AES-256-GCM up to this size for lower overhead, and AEGIS-256 above it for speed. */
    private const int SMALL_VALUE_BYTES = 1024;

    /** Maximum number of requests accepted in a single API call. */
    private const int MAX_REQUESTS = 100;

    /**
     * Maximum JSON nesting depth for API responses (`public_key` nests
     * deepest: response -> results -> result -> public_keys -> key -> fields).
     */
    private const int ANSWER_DEPTH = 6;

    /** Maximum JSON nesting depth for a problem answer, whose error tree has two levels for each level of the request. */
    private const int PROBLEM_DEPTH = 16;

    /** How many refused fields a failure's cause names at most. */
    private const int MAX_REFUSED_FIELDS = 3;

    /** Field name used when wrapping `encrypt()`'s single value in an envelope. */
    private const string VALUE = 'value';

    /** Wire field names defined by the ZanKMS API. */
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

    /** Shared cURL handle reused across requests from this client. */
    private ZanCurl $curl;

    /**
     * @param AccessTokenSource $tokens Source of bearer credentials for each
     *     call (a refreshed access token for ZanKMS or a static API key).
     * @param DataKeyCache|null $cache Optional in-memory cache for generated
     *     and opened data keys; null keeps none.
     */
    public function __construct(
        private string $endpoint,
        private AccessTokenSource $tokens,
        private ?DataKeyCache $cache = null,
        /** Require public destination addresses (default true). Pass `publicAddressesOnly: false` by name only to reach a stand-in for ZanKMS on your own network, for example in a test. */ private bool $publicAddressesOnly = true,
    ) {
        if (!str_starts_with(strtolower($this->endpoint), 'https://')) {
            throw new InvalidArgumentException(
                message: 'ZanKMS endpoint must use HTTPS.',
            );
        }
        $this->curl = new ZanCurl();
    }

    /** Builds an UNAVAILABLE KmsFailure with the given cause string. */
    private function unavailable(string $cause): KmsFailure
    {
        return new KmsFailure(
            failure: KmsFailureReason::UNAVAILABLE,
            cause: $cause,
        );
    }

    /**
     * Encrypts a single value into `[data cipher (2)][encrypted data key][nonce][ciphertext + tag]`.
     * When `$cipher` is omitted, values up to 1 KiB use AES-256-GCM and larger
     * ones use AEGIS-256. Each value gets its own data key so one key is never
     * reused across ciphers.
     *
     * @param string|null $context Associated context this value is bound to
     *     (for example, row and column name). Values encrypted without a context
     *     can be moved to another row and still decrypt, so pass `null` only
     *     when no context applies.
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
     * @param string|null $context Associated context used during encryption.
     *     Required explicitly so omitting context is visible at the call site.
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
            throw new ZanKmsException(failure: KmsFailureReason::INVALID);
        }
        $keyLength =
            Cipher::BLOB_HEADER_BYTES
            + $keyCipher->nonceLength()
            + $cipher->keyLength()
            + $keyCipher->tagLength();
        if (strlen($ciphertextBlob) < 2 + $keyLength) {
            throw new ZanKmsException(failure: KmsFailureReason::INVALID);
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
     * Signs `$message` with the specified key version (or the active version),
     * returning the signature, version ID, and algorithm. When
     * `$expectedAlgorithm` is set (Ed25519, ML-DSA-44, ML-DSA-65, or ML-DSA-87),
     * signing fails with WRONG_ALGORITHM if the version uses a different
     * algorithm—protecting verifiers that expect one algorithm after key rotation.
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
                failure: KmsFailureReason::UNAVAILABLE,
                cause: self::NOT_WELL_FORMED,
            );
        }
        // Older ZanKMS servers ignore expected algorithm, so enforce it on the response too.
        $unexpected =
            $expectedAlgorithm !== null
            && $algorithm !== $expectedAlgorithm;
        if ($unexpected) {
            throw new ZanKmsException(failure: KmsFailureReason::WRONG_ALGORITHM);
        }
        return new Signature(
            signature: $signature,
            keyVersionId: $signedBy,
            algorithm: $algorithm,
        );
    }

    /**
     * Decapsulates the 32-byte shared secret from a 1,568-byte ML-KEM-1024
     * ciphertext using the specified key version (or the active version).
     * Tampered or mismatched ciphertexts return a pseudorandom secret without
     * an error (FIPS 203 implicit rejection).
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
                failure: KmsFailureReason::UNAVAILABLE,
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
                    failure: KmsFailureReason::UNAVAILABLE,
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
     * Generates a new data key for `$cipher` under `$keyId` (or the
     * organization's default key), returning both the plaintext key and its
     * encrypted form for custom formats such as chunked files. Stores the key
     * in the cache. Returns a KmsFailure if ZanKMS refuses or can't be reached.
     */
    public function generateDataKey(
        Cipher $cipher,
        ?string $keyId = null,
    ): DataKey|KmsFailure {
        [$dataKey, $encryptedDataKey] = $this->generateDataKeys(envelopes: [
            // Only generating a data key here; there is no plaintext value to bind to a context.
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
            return new KmsFailure(failure: KmsFailureReason::INVALID);
        }
        return new DataKey(
            dataKey: $dataKey,
            encryptedDataKey: $encryptedDataKey,
        );
    }

    /**
     * Opens an encrypted data key from `generateDataKey()`, returning it
     * from the cache or fetching it via one `decrypt` call (and caching it).
     * Returns a KmsFailure if ZanKMS refuses or can't be reached.
     */
    public function openDataKey(string $encryptedDataKey): string|KmsFailure
    {
        return $this->openDataKeys(
            encryptedDataKeys: [$encryptedDataKey],
        )[0];
    }

    /**
     * Encrypts each envelope's plaintexts locally under its data key: new-row
     * keys are generated in one `generate_data_key` batch call, and existing-row
     * keys are opened in one `decrypt` batch call (or read from the cache).
     * Envelopes whose key is refused or mismatched return a KmsFailure.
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
                    failure: KmsFailureReason::INVALID,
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
     * Decrypts each envelope's ciphertexts locally after opening all data
     * keys in one `decrypt` batch call (or reading from the cache). Envelopes
     * whose key is refused or whose values fail authentication return a KmsFailure.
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
                        failure: KmsFailureReason::INVALID,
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
     * A data key's stored form encrypted again under its key's current
     * version, in ZanKMS: the data key stays the same, so what it
     * encrypted is read as before. It needs keys:decrypt and keys:encrypt.
     */
    public function reencryptDataKey(string $encryptedDataKey): string|KmsFailure
    {
        $result = $this->call(
            operation: ApiOperation::REENCRYPT,
            requests: [[self::CIPHERTEXT_BLOB => base64_encode($encryptedDataKey)]],
            answered: [self::CIPHERTEXT_BLOB],
        )[0];
        return $result instanceof KmsFailure ? $result : $result[self::CIPHERTEXT_BLOB];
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
            // Omitting key_id instructs ZanKMS to use the organization's default key.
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
     * Opens encrypted data keys (deduplicated), keyed by original index,
     * reading from the cache first and fetching misses in one `decrypt` call.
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
     * Sends a JSON batch request and returns one result per item, or a
     * KmsFailure: 401 maps to UNAUTHORIZED, other 4xx errors (except 429) map
     * to INVALID_REQUEST, and 429/5xx/network errors map to retryable UNAVAILABLE.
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
            fields: [self::REQUESTS => $requests],
            customOptions: [
                CURLOPT_CONNECTTIMEOUT => 3,
                CURLOPT_TIMEOUT => 15,
            ],
            customHeaders: [
                'Accept' => 'application/json',
                'Authorization' => 'Bearer ' . $token,
            ],
            publicAddressesOnly: $this->publicAddressesOnly,
        );
        $status = $response->httpStatusCode;
        if ($status === 401) {
            if ($this->tokens instanceof DroppableAccessTokenSource) {
                $this->tokens->dropRefused(token: $token);
            }
            return new KmsFailure(failure: KmsFailureReason::UNAUTHORIZED);
        }
        // 429 indicates rate or quota exhaustion rather than a bad request, so treat it as retryable.
        $refusedAsSent = $status >= 400 && $status < 500 && $status !== 429;
        if ($refusedAsSent) {
            return new KmsFailure(
                failure: KmsFailureReason::INVALID_REQUEST,
                cause: self::refusalCause(
                    status: $status,
                    body: $response->body,
                ),
            );
        }
        if ($status !== 200) {
            return $this->unavailable(
                cause: match (true) {
                    $status === 0 => $response->timedOut
                        ? "no answer, timed out: {$response->errorMessage}"
                        : "no answer: {$response->errorMessage}",
                    // Who refused: the router's limit (rate_limited) or the organization's plan (api_usage_limit_reached, decapsulation_limit_reached).
                    $status === 429 => '429 ' . self::problemCode(problem: self::problem(body: $response->body)),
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
     * What a refused call names, for the log: the status, the problem's
     * code and the first fields it marks, such as
     * `422 input_invalid requests.0.key_id`. Never a sentence or a value.
     */
    private static function refusalCause(int $status, string $body): string
    {
        $problem = self::problem(body: $body);
        $errors = $problem['errors'] ?? null;
        $fields = self::refusedFields(
            node: is_array($errors) ? $errors['body'] ?? null : null,
            path: '',
            most: self::MAX_REFUSED_FIELDS,
        );
        $cause = "{$status} " . self::problemCode(problem: $problem);
        return $fields === []
            ? $cause
            : $cause . ' ' . implode(separator: ', ', array: $fields);
    }

    /**
     * The first fields an error tree marks, each by its path in the
     * request. A node holds `messages` about itself and its failing
     * `children` by name or position; one whose name has no form a log may
     * hold is left out with all below it.
     *
     * @return list<string>
     */
    private static function refusedFields(
        mixed $node,
        string $path,
        int $most,
    ): array {
        if (!is_array($node)) {
            return [];
        }
        $fields =
            $path !== '' && ($node['messages'] ?? []) !== []
                ? [$path]
                : [];
        $children = $node['children'] ?? null;
        foreach (is_array($children) ? $children : [] as $name => $child) {
            $left = $most - count($fields);
            if ($left <= 0) {
                break;
            }
            if (!self::isLoggableCode(code: (string)$name)) {
                continue;
            }
            $below = self::refusedFields(
                node: $child,
                path: $path === '' ? (string)$name : "{$path}.{$name}",
                most: $left,
            );
            $fields = [...$fields, ...$below];
        }
        return $fields;
    }

    /** @return array<array-key, mixed>|null */
    private static function problem(string $body): ?array
    {
        return ZanUtils::decodeJsonArray(
            json: $body,
            depth: self::PROBLEM_DEPTH,
        );
    }

    /**
     * The code a problem answer names, the last part of its `type`
     * (rate_limited, api_usage_limit_reached), for the log; "with no
     * code" when it names none a log may hold.
     *
     * @param array<array-key, mixed>|null $problem
     */
    private static function problemCode(?array $problem): string
    {
        $type = $problem['type'] ?? null;
        if (!is_string(value: $type)) {
            return 'with no code';
        }
        $slash = strrpos(haystack: $type, needle: '/');
        $code = $slash === false
            ? $type
            : substr(string: $type, offset: $slash + 1);
        return self::isLoggableCode(code: $code)
            ? $code
            : 'with no code';
    }

    /** Whether a code an answer names has the form a log may hold. */
    private static function isLoggableCode(string $code): bool
    {
        return preg_match(pattern: '/^[a-z0-9_]{1,64}$/D', subject: $code) === 1;
    }

    /**
     * One result: as answered, its byte fields decoded, when it is OK;
     * else why not. A refusal (400 or 403) for a reason this client doesn't
     * know keeps that reason as its cause. Any other result that is neither
     * is treated as ZanKMS being unavailable. Its other fields are the
     * caller's to check.
     *
     * @param list<string> $answered
     *
     * @return array<string, mixed>|KmsFailure
     */
    private function result(mixed $result, array $answered): array|KmsFailure
    {
        $status = is_array($result) ? $result[self::STATUS] ?? null : null;
        if ($status !== 200) {
            $error = is_array($result) ? $result[self::ERROR] ?? null : null;
            $refusal = KmsFailureReason::ofRefusal(error: $error);
            if ($refusal !== KmsFailureReason::UNAVAILABLE) {
                return new KmsFailure(failure: $refusal);
            }
            $unknownReason =
                ($status === 400 || $status === 403)
                && is_string($error)
                && KmsFailureReason::tryFrom($error) === null
                && self::isLoggableCode(code: $error);
            return $unknownReason
                ? new KmsFailure(
                    failure: KmsFailureReason::UNKNOWN_REASON,
                    cause: $error,
                )
                : $this->unavailable(
                    cause: 'the item answered ' . (is_int($status) ? "status {$status}" : 'without a status'),
                );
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

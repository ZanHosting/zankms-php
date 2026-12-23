# zankms

`zankms` is the PHP client for [ZanKMS](https://zankms.com), ZanHosting's hosted key-management service for envelope encryption, digital signing, and post-quantum key decapsulation. Use it in PHP applications that want managed keys while keeping plaintexts local. Data encryption and decryption run locally with libsodium (`AES-256-GCM`, `AEGIS-128L`, or `AEGIS-256`) so plaintexts never leave your server, while ZanKMS generates and opens data keys, signs messages, lists public keys, and decapsulates ML-KEM-1024 ciphertexts. See [CONTRACT.md](CONTRACT.md) for the full wire and behavior contract.

## Installation

```sh
composer require zanhosting/zankms
```

Requires PHP 8.5 or newer with the extensions `ctype`, `curl`, `filter`, `hash`, `json`, `mbstring`, and `sodium` (built against libsodium 1.0.19 or newer).

## Usage

### Creating a client and encrypting a single value

```php
use ZanHosting\ZanKms\ZanKmsClient;

$kms = new ZanKmsClient(
    endpoint: 'https://kms.example',
    tokens: $accessTokenSource, // implements AccessTokenSource
    cache: $dataKeyCache,       // optional DataKeyCache
);

$blob = $kms->encrypt(
    plaintext: 'secret value',
    context: 'users.42.api_token',
);

$plaintext = $kms->decrypt(
    ciphertextBlob: $blob,
    context: 'users.42.api_token',
);
```

A `context` binds each encrypted value to its storage location (such as its table, row, and column), so it decrypts only under that same context. Without a context, a ciphertext copied from one database row could be decrypted in another. For that reason, `encrypt()`, `decrypt()`, `PlaintextEnvelope::forNewRow()`, and `forExistingRow()` don't default the context: pass one whenever a value belongs to a specific record, and pass `null` explicitly only when it doesn't.

By default, `ZanKmsClient` sets `publicAddressesOnly` to `true`, requiring `endpoint` to be a public HTTPS address on port 443 resolved by DNS with no proxy. Explicitly pass `publicAddressesOnly: false` only if you are connecting to your own ZanKMS instance at an internal address.

Keep any optional `DataKeyCache` in memory only; never write opened data keys to disk or to a cache that another account can write to.

### Providing access tokens

`ZanKmsClient` authenticates requests to ZanKMS with a bearer credential from an `AccessTokenSource` (from `zanhosting/zancurl`): any class implementing `accessToken(): ?string` that returns the token to send, or `null` when no token is available. If you use a static key, implement a class that returns that key. To use short-lived ZanAuth access tokens that refresh automatically, wrap ZanAuth's PHP SDK (`composer require zanhosting/zanauth`) in a small adapter:

```php
use ZanHosting\ZanCurl\_interface\AccessTokenSource;
use ZanHosting\ZanKms\ZanKmsClient;

final readonly class ZanKmsTokens implements AccessTokenSource
{
    public function __construct(
        private \ZanAuth\Client $zanAuth,
        private string $audience,
    ) {}

    public function accessToken(): ?string
    {
        try {
            return $this->zanAuth->machine->token(resource: $this->audience)->token;
        } catch (\ZanAuth\ZanAuthError) {
            return null; // ZanKmsClient will report a missing machine token
        }
    }
}

$kms = new ZanKmsClient(
    endpoint: 'https://kms.example',
    tokens: new ZanKmsTokens(
        zanAuth: new \ZanAuth\Client(
            (string)getenv('ZANKMS_ISSUER'),
            (string)getenv('ZANKMS_CLIENT_ID'),
            (string)getenv('ZANKMS_CLIENT_SECRET'),
        ),
        audience: (string)getenv('ZANKMS_AUDIENCE'),
    ),
);
```

The issuer, audience (ZanKMS's API audience, shown on that app's page in ZanAuth), and client ID and secret come from the service you created in ZanAuth for your application and assigned a role in ZanKMS's API (see [the Machines guide](https://zanauth.com/docs/guides/machines)). Read these values from the environment or your secret store rather than hardcoding them. Because the SDK caches the token until shortly before it expires, calling `accessToken()` on every request is safe. PHP web apps normally keep nothing in memory between requests, so pass the SDK a persistent cache, such as its `\ZanAuth\FileCache`, to reuse tokens across requests.

### Encrypting and decrypting batched envelopes

```php
use ZanHosting\ZanKms\_dto\CiphertextEnvelope;
use ZanHosting\ZanKms\_dto\KmsFailure;
use ZanHosting\ZanKms\_dto\PlaintextEnvelope;

$encrypted = $kms->encryptMany([
    PlaintextEnvelope::forNewRow(
        plaintexts: ['email' => 'alice@example.com'],
        context: 'row-42',
    ),
]);

$row = $encrypted[0];
if (!$row instanceof KmsFailure) {
    $decrypted = $kms->decryptMany([
        new CiphertextEnvelope(
            encryptedDataKey: $row->encryptedDataKey,
            cipher: $row->cipher,
            ciphertexts: $row->ciphertexts,
            context: 'row-42',
        ),
    ]);
}
```

### Signing a message

```php
$signature = $kms->sign(
    message: $payload,
    keyId: $signingKeyId,
    expectedAlgorithm: 'Ed25519',
);
```

## Main components

- `ZanKmsClient`: Client for single-value encryption (`encrypt()` and `decrypt()`), batched row envelopes (`encryptMany()` and `decryptMany()`), raw data keys (`generateDataKey()` and `openDataKey()`), signing (`sign()`), public key listing (`publicKeys()`), and ML-KEM-1024 decapsulation (`decapsulate()`).
- `_enum\Cipher`: Local authenticated encryption (AEAD) cipher implementations (`AES_256_GCM`, `AEGIS_128L`, and `AEGIS_256`).
- `_enum\CryptoFailure`: Structured failure codes returned by the API or client.
- `_enum\ApiOperation` and `_enum\ApiVersion`: API route and version enums.
- `_dto\PlaintextEnvelope`, `_dto\CiphertextEnvelope`, `_dto\KmsFailure`, `_dto\DataKey`, `_dto\PublicKey`, `_dto\Signature`, and `_dto\SharedSecret`: Value objects for requests, responses, and failures.
- `_exception\ZanKmsException`: Exception thrown by single-item methods on failure.
- `_interface\DataKeyCache`: Optional cache interface for opened and generated data keys.

When ZanKMS is unavailable, the failure also reports the underlying cause. `CryptoFailure::UNAVAILABLE` still represents transient errors where retrying later may succeed. You can inspect the specific reason through `ZanKmsException::$cause`, `KmsFailure::$cause`, or `KmsFailure::describe()`, and it is also included in the exception message (for example, `ZanKMS answered unavailable (no answer: ...)`). The client distinguishes five cases: no machine token (the token source returned none, so no request was sent), no response (no HTTP response arrived, followed by the cURL error), HTTP 429 (the organization's rate limit was reached), a 5xx HTTP status (including the status code, such as `status 503`), and a malformed response that doesn't contain one well-formed result per request.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).

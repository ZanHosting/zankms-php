# zankms

`zankms` is the PHP client for [ZanKMS](https://zankms.com), ZanHosting's hosted key-management service for envelope encryption, digital signing, and post-quantum key decapsulation. Use it in PHP applications that want managed keys while keeping plaintexts local. Data encryption and decryption run locally with libsodium (`AES-256-GCM`, `AEGIS-128L`, or `AEGIS-256`) so plaintexts never leave your server, while ZanKMS generates and opens data keys, signs messages, lists public keys, and decapsulates ML-KEM-1024 ciphertexts. See [CONTRACT.md](CONTRACT.md) for the full wire and behavior contract.

## Installation

```sh
composer require zanhosting/zankms
```

ZanHosting's PHP libraries are released together under one version number, and libraries that use each other must have the same version. Update them all at once, because Composer can leave a library unchanged when you name only that one:

```sh
composer update "zanhosting/*"
```

Versions follow [Calendar Versioning](https://calver.org) as year, month, and count: `2026.12.0` is the first version of December 2026. Code that works with one version keeps working with every later version of the same year, unless a security fix makes a change unavoidable. Anything marked `@internal` can change in any version.

Requires PHP 8.5 or newer with the extensions `ctype`, `curl`, `filter`, `hash`, `json`, `mbstring`, and `sodium` (built against libsodium 1.0.19 or newer).

## Usage

### Creating a client and encrypting a single value

In [ZanKMS](https://zankms.com), first create an encryption key on your organization's **Keys** page. The first one becomes the organization's default key. Then create a machine on the **People and machines** page and choose its roles. ZanKMS shows the machine's static key once. Keep it in your environment or secret store, never in your code.

```php
use ZanHosting\ZanCurl\_interface\AccessTokenSource;
use ZanHosting\ZanKms\ZanKmsClient;

final readonly class ZanKmsStaticKey implements AccessTokenSource
{
    public function __construct(
        #[\SensitiveParameter] private string $staticKey,
    ) {}

    public function accessToken(): ?string
    {
        return $this->staticKey;
    }
}

$kms = new ZanKmsClient(
    endpoint: 'https://zankms.com',
    tokens: new ZanKmsStaticKey(staticKey: (string)getenv('ZANKMS_STATIC_KEY')),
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

Without a `keyId`, ZanKMS encrypts with your organization's default key. A machine whose role is on a key ring or on a single key can't use that one, so pass the ID of a key it has a role on as `keyId`. Without it, ZanKMS refuses the call, and the failure's `cause` names `key_id`.

A `context` binds each encrypted value to its storage location (such as its table, row, and column), so it decrypts only under that same context. Without a context, a ciphertext copied from one database row could be decrypted in another. For that reason, `encrypt()`, `decrypt()`, `PlaintextEnvelope::forNewRow()`, and `forExistingRow()` don't default the context: pass one whenever a value belongs to a specific record, and pass `null` explicitly only when it doesn't.

By default, `ZanKmsClient` sets `publicAddressesOnly` to `true`, requiring `endpoint` to be a public HTTPS address on port 443 resolved by DNS with no proxy. Pass `false` only to reach a stand-in for ZanKMS on your own network, for example in a test.

To reuse opened data keys, pass a `DataKeyCache` as `cache`. Keep it in memory only; never write opened data keys to disk or to a cache that another account can write to.

### Using short-lived access tokens

`ZanKmsClient` sends whatever its `AccessTokenSource` (from `zanhosting/zancurl`) returns as the bearer credential, or reports a failure when it returns `null`. The static key above works as it is. To send access tokens that expire and are replaced automatically instead, add a client secret on the machine's page in ZanKMS, install ZanAuth's PHP SDK (`composer require zanhosting/zanauth`), and wrap it in a small adapter:

```php
use ZanHosting\ZanCurl\_interface\AccessTokenSource;
use ZanHosting\ZanKms\ZanKmsClient;

final readonly class ZanKmsTokens implements AccessTokenSource
{
    public function __construct(
        private \ZanAuth\Client $zanAuth,
    ) {}

    public function accessToken(): ?string
    {
        try {
            return $this->zanAuth->machine->token(resource: 'https://zankms.com')->token;
        } catch (\ZanAuth\ZanAuthError) {
            return null; // ZanKmsClient will report a missing machine token
        }
    }
}

$kms = new ZanKmsClient(
    endpoint: 'https://zankms.com',
    tokens: new ZanKmsTokens(
        zanAuth: new \ZanAuth\Client(
            'https://zankms.zanauth.com',
            (string)getenv('ZANKMS_CLIENT_ID'),
            (string)getenv('ZANKMS_CLIENT_SECRET'),
        ),
    ),
);
```

Both addresses are the same for every customer. Only the client ID and secret are yours, and they belong in your environment or secret store. Because the SDK caches the token until shortly before it expires, calling `accessToken()` on every request is safe. PHP web apps normally keep nothing in memory between requests, so pass the SDK a persistent cache, such as its `\ZanAuth\FileCache`, to reuse tokens across requests.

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

- `ZanKmsClient`: Client for single-value encryption (`encrypt()` and `decrypt()`), batched row envelopes (`encryptMany()` and `decryptMany()`), raw data keys (`generateDataKey()` and `openDataKey()`), a data key encrypted again under its key's current version (`reencryptDataKey()`), signing (`sign()`), public key listing (`publicKeys()`), and ML-KEM-1024 decapsulation (`decapsulate()`).
- `_enum\Cipher`: Local authenticated encryption (AEAD) cipher implementations (`AES_256_GCM`, `AEGIS_128L`, and `AEGIS_256`). Cases can be added in any version, so a `match` over them needs a `default`.
- `_enum\KmsFailureReason`: Why a request returned no result, from the API or the client. Cases can be added in any version, so a `match` over them needs a `default`.
- `_dto\PlaintextEnvelope`, `_dto\CiphertextEnvelope`, `_dto\KmsFailure`, `_dto\DataKey`, `_dto\PublicKey`, `_dto\Signature`, and `_dto\SharedSecret`: Value objects for requests, responses, and failures.
- `_exception\ZanKmsException`: Exception thrown by single-item methods on failure.
- `_interface\DataKeyCache`: Optional cache interface for opened and generated data keys.

A refusal for a reason this version of the client doesn't know is `KmsFailureReason::UNKNOWN_REASON`, and its `cause` holds the reason as ZanKMS named it.

When ZanKMS refuses the call as it was sent (`KmsFailureReason::INVALID_REQUEST`), `cause` holds the HTTP status, the problem's code, and up to three of the refused fields, such as `422 input_invalid requests.0.key_id`, where `requests.0` is the first request in that call. In this example, the request needs a `keyId`. `cause` never contains a value you sent. It is meant for your log, and its wording can change in any version, so decide by the `KmsFailureReason` instead.

When ZanKMS is unavailable, the failure also reports the underlying cause. `KmsFailureReason::UNAVAILABLE` still represents transient errors where retrying later may succeed. You can inspect the specific reason through `ZanKmsException::$cause`, `KmsFailure::$cause`, or `KmsFailure::describe()`, and it is also included in the exception message (for example, `ZanKMS answered unavailable (no answer: ...)`). The client distinguishes five cases: no machine token (the token source returned none, so no request was sent), no response (no HTTP response arrived, followed by the cURL error), HTTP 429 (the organization's rate limit was reached), a 5xx HTTP status (including the status code, such as `status 503`), and a malformed response that doesn't contain one well-formed result per request.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).

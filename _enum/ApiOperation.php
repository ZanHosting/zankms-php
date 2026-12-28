<?php

declare(strict_types=1);

namespace ZanHosting\ZanKms\_enum;

/**
 * Versioned API operation route segments (kept here so this package has no framework runtime dependencies).
 *
 * @internal
 */
enum ApiOperation: string
{
    case ENCRYPT = 'encrypt';
    case DECRYPT = 'decrypt';
    case REENCRYPT = 'reencrypt';
    case GENERATE_DATA_KEY = 'generate_data_key';
    case SIGN = 'sign';
    case PUBLIC_KEY = 'public_key';
    case DECAPSULATE = 'decapsulate';
}

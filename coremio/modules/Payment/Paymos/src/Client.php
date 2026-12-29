<?php

/**
 * Paymos Payments for WISECP v5 — Origin-Locked Zero-Dependency Merchant API v1 Client.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp;

use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use JsonException;
use stdClass;

/**
 * Zero-dependency PHP 8.1+ Paymos Merchant API v1 client for WISECP v5.
 *
 * Security invariants:
 * - Strictly origin-locked to https://api.paymos.io (loopback HTTP requires explicit opt-in).
 * - TLS 1.2+ enforced, peer/host verification enabled, HTTP redirects disabled (3xx rejected).
 * - 1 MiB response body cap enforced before buffering.
 * - Strict 8-field allowlist on POST /v1/invoices; strict payment_url allowlist
 *   (https://checkout.paymos.io/invoice/{id} and https://pay.paymos.io/i/{id},
 *   permitting an optional safe query string such as ?returnUrl=...).
 * - Structured PaymosException carrying sanitized RFC 9457 ProblemDetails (never leaks secrets).
 */
final class Client
{
    public const DEFAULT_TIMEOUT_SECONDS = Constants::DEFAULT_TIMEOUT_SECONDS;
    public const MIN_TIMEOUT_SECONDS = Constants::MIN_TIMEOUT_SECONDS;
    public const MAX_TIMEOUT_SECONDS = Constants::MAX_TIMEOUT_SECONDS;
    public const DEFAULT_MAX_RETRIES = Constants::DEFAULT_MAX_RETRIES;
    public const DEFAULT_BASE_DELAY_MS = Constants::DEFAULT_BASE_DELAY_MS;
    public const MAX_RESPONSE_BYTES = Constants::MAX_API_RESPONSE_BYTES; // 1 MiB
    public const MAX_JSON_DEPTH = Constants::MAX_JSON_DEPTH;

    private const CHECKOUT_URL_RE = '/\Ahttps:\/\/(?:checkout\.paymos\.io\/invoice|pay\.paymos\.io\/i)\/([A-Za-z0-9_-]{1,128})(?:\?([\x21-\x7E]+))?\z/';
    private const INVOICE_ID_RE = '/\A[A-Za-z0-9_-]{1,128}\z/';
    private const PREFIXED_INVOICE_ID_RE = '/\Ainv_[A-Za-z0-9_-]{1,124}\z/';
    private const PREFIXED_PROJECT_ID_RE = '/\Aprj_[A-Za-z0-9_-]{1,124}\z/';
    private const RESOURCE_ID_RE = '/\A[A-Za-z0-9_-]{1,128}\z/';
    private const LOOPBACK_HTTP_RE = '/\Ahttp:\/\/(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})\/?\z/';
    private const NON_NEGATIVE_DECIMAL_RE = '/\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/';
    private const BAD_PERCENT_ESCAPE_RE = '/%(?![0-9A-Fa-f]{2})/';

    /** @var list<string> */
    private const IDEMPOTENT_RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS'];

    /** @var list<string> */
    private const RATE_LIMIT_RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST'];

    private string $apiKey;
    private string $apiSecret;
    private string $projectId;
    private string $baseUrl;
    private int $timeoutSeconds;
    private int $maxRetries;
    private int $baseDelayMs;
    private bool $allowLoopback;

    /** @var array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}|null */
    private ?array $keyMeta;

    /** @var callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null */
    private $transport;

    /** @var callable(): int */
    private $clock;

    /** @var callable(int): void */
    private $sleeper;

    /**
     * @param callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null $transport
     * @param callable(): int|null                                                                                                             $clock
     * @param callable(int): void|null                                                                                                         $sleeper
     * @throws InvalidArgumentException
     */
    public function __construct(
        string $apiKey = '',
        string $apiSecret = '',
        string $projectId = '',
        string $baseUrl = Constants::API_BASE_URL,
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
        ?callable $transport = null,
        ?callable $clock = null,
        bool $allowInsecureLoopback = false,
        int $maxRetries = self::DEFAULT_MAX_RETRIES,
        int $baseDelayMs = self::DEFAULT_BASE_DELAY_MS,
        ?callable $sleeper = null
    ) {
        if ($apiKey !== '' || $apiSecret !== '') {
            $this->keyMeta = Redactor::validateCredentialPair($apiKey, $apiSecret);
        } else {
            $this->keyMeta = null;
        }

        if ($projectId !== '') {
            self::validateProjectId($projectId);
        }

        $this->apiKey = $apiKey;
        $this->apiSecret = $apiSecret;
        $this->projectId = $projectId;
        $this->allowLoopback = $allowInsecureLoopback;
        $this->baseUrl = self::validateApiBaseUrl($baseUrl, $allowInsecureLoopback);
        $this->timeoutSeconds = max(self::MIN_TIMEOUT_SECONDS, min(self::MAX_TIMEOUT_SECONDS, $timeoutSeconds));
        $this->maxRetries = max(0, min(5, $maxRetries));
        $this->baseDelayMs = max(0, min(10000, $baseDelayMs));
        $this->transport = $transport;
        $this->clock = $clock ?? static fn(): int => time();
        $this->sleeper = $sleeper ?? static function (int $delayMs): void {
            if ($delayMs > 0) {
                usleep($delayMs * 1000);
            }
        };
    }

    public function getBaseUrl(): string
    {
        return $this->baseUrl;
    }

    public function getProjectId(): string
    {
        return $this->projectId;
    }

    public function hasCredentials(): bool
    {
        return $this->keyMeta !== null && $this->apiKey !== '' && $this->apiSecret !== '';
    }

    public function isSandbox(): bool
    {
        return $this->keyMeta !== null && $this->keyMeta['environment'] === 'sandbox';
    }

    /**
     * @return 'live'|'sandbox'|null
     */
    public function getEnvironment(): ?string
    {
        return $this->keyMeta['environment'] ?? null;
    }

    /**
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}|null
     */
    public function getKeyMetadata(): ?array
    {
        return $this->keyMeta;
    }

    // -------------------------------------------------------------------------
    // Static origin, payment_url, identifier & decimal amount validators
    // -------------------------------------------------------------------------

    /**
     * Validate and normalize the Paymos Merchant API origin.
     *
     * @throws InvalidArgumentException
     */
    public static function validateApiBaseUrl(
        string $baseUrl = Constants::API_BASE_URL,
        bool $allowInsecureLoopback = false
    ): string {
        if ($baseUrl === '' || strlen($baseUrl) > Constants::MAX_URL_LENGTH) {
            throw new InvalidArgumentException('Paymos API base_url must be https://api.paymos.io.');
        }
        if (
            !Redactor::isAsciiOnly($baseUrl)
            || $baseUrl !== trim($baseUrl)
            || Redactor::containsControlChar($baseUrl)
        ) {
            throw new InvalidArgumentException('Paymos API base_url must be printable ASCII without whitespace or controls.');
        }
        if (strpbrk($baseUrl, "?#\\@;") !== false) {
            throw new InvalidArgumentException(
                'Paymos API base_url must not contain userinfo, query, fragment, matrix params, or backslashes.'
            );
        }

        if ($baseUrl === Constants::API_BASE_URL || $baseUrl === (Constants::API_BASE_URL . '/')) {
            return Constants::API_BASE_URL;
        }

        if ($allowInsecureLoopback && preg_match(self::LOOPBACK_HTTP_RE, $baseUrl, $matches) === 1) {
            $host = $matches[1];
            $port = (int) $matches[2];
            if ($port >= 1 && $port <= 65535) {
                return 'http://' . $host . ':' . $port;
            }
        }

        throw new InvalidArgumentException(
            'Untrusted Paymos API base_url rejected: requests are strictly locked to https://api.paymos.io '
            . '(loopback HTTP requires explicit opt-in).'
        );
    }

    /**
     * Strictly validate a Hosted Checkout payment_url against the Paymos allowlist:
     *   - https://checkout.paymos.io/invoice/{id}[?query]
     *   - https://pay.paymos.io/i/{id}[?query]
     *
     * Allows an optional safe query string (such as ?returnUrl=...) while rejecting
     * non-HTTPS, other hosts, ports, userinfo, fragments, backslashes, traversal,
     * credential prefixes, javascript:/data: returnUrl, and invoice_id mismatches.
     *
     * @throws InvalidArgumentException
     */
    public static function validatePaymentUrl(string $url, ?string $expectedInvoiceId = null): string
    {
        if ($url === '' || strlen($url) > Constants::MAX_URL_LENGTH) {
            throw new InvalidArgumentException(
                'Checkout payment_url must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.'
            );
        }
        if (!Redactor::isAsciiOnly($url) || Redactor::containsControlChar($url) || strpbrk($url, "#\\@\"'<>`") !== false) {
            throw new InvalidArgumentException(
                'Checkout payment_url must be printable ASCII without fragments, backslashes, userinfo, quotes, angle brackets, backticks, or controls.'
            );
        }
        if (preg_match(self::CHECKOUT_URL_RE, $url, $matches) !== 1) {
            throw new InvalidArgumentException(
                'Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} '
                . 'or https://pay.paymos.io/i/{id} (optional query string permitted).'
            );
        }

        $invoiceId = self::validateInvoiceId($matches[1]);
        if ($expectedInvoiceId !== null && trim($expectedInvoiceId) !== '') {
            if (!hash_equals(trim($expectedInvoiceId), $invoiceId)) {
                throw new InvalidArgumentException('Checkout payment_url invoice ID does not match expected invoice_id.');
            }
        }

        $parsed = parse_url($url);
        if (
            !is_array($parsed)
            || ($parsed['scheme'] ?? '') !== 'https'
            || !in_array((string) ($parsed['host'] ?? ''), Constants::ALLOWED_CHECKOUT_HOSTS, true)
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['port'])
            || isset($parsed['fragment'])
        ) {
            throw new InvalidArgumentException('Checkout payment_url failed structural Hosted Checkout validation.');
        }

        $query = $matches[2] ?? null;
        if ($query !== null) {
            if (
                str_contains($query, '?')
                || preg_match(self::BAD_PERCENT_ESCAPE_RE, $query) === 1
                || Redactor::containsAnchoredSecretPrefix($query)
            ) {
                throw new InvalidArgumentException('Checkout payment_url query string is malformed or contains disallowed tokens.');
            }
            $inspection = Signer::inspectMultiPassPercent($query);
            if ($inspection['exceeded']) {
                throw new InvalidArgumentException('Checkout payment_url query string contains excessive percent-encoding.');
            }
            foreach ($inspection['passes'] as $decodedPass) {
                if (
                    Redactor::containsControlChar($decodedPass)
                    || Redactor::containsAnchoredSecretPrefix($decodedPass)
                    || strpbrk($decodedPass, "\"'<>`") !== false
                ) {
                    throw new InvalidArgumentException('Checkout payment_url query string contains disallowed content.');
                }
            }

            $redirectKeys = [
                'returnurl'    => true,
                'return_url'   => true,
                'cancelurl'    => true,
                'cancel_url'   => true,
                'redirecturl'  => true,
                'redirect_url' => true,
                'successurl'   => true,
                'success_url'  => true,
            ];

            foreach (explode('&', $query) as $pair) {
                if ($pair === '') {
                    throw new InvalidArgumentException('Checkout payment_url query string contains an empty parameter.');
                }
                if (str_contains($pair, '=')) {
                    [$k, $v] = explode('=', $pair, 2);
                    $keyInspection = Signer::inspectMultiPassPercent($k);
                    if ($keyInspection['exceeded']) {
                        throw new InvalidArgumentException('Checkout payment_url query key contains excessive percent-encoding.');
                    }
                    $isRedirectParam = false;
                    foreach ($keyInspection['passes'] as $keyCandidate) {
                        if (isset($redirectKeys[strtolower($keyCandidate)])) {
                            $isRedirectParam = true;
                            break;
                        }
                    }

                    if ($isRedirectParam) {
                        $valInspection = Signer::inspectMultiPassPercent($v);
                        if ($valInspection['exceeded']) {
                            throw new InvalidArgumentException('Checkout payment_url redirect parameter contains excessive percent-encoding.');
                        }
                        $decVal = rawurldecode($v);
                        $deepestVal = (string) end($valInspection['passes']);
                        foreach ([$decVal, $deepestVal] as $candidateVal) {
                            if (
                                $candidateVal === ''
                                || $candidateVal !== trim($candidateVal)
                                || Redactor::containsControlChar($candidateVal)
                                || strpbrk($candidateVal, "#\\@\"'<>`") !== false
                            ) {
                                throw new InvalidArgumentException('Checkout payment_url redirect parameter contains disallowed characters.');
                            }
                            $parsedReturn = parse_url($candidateVal);
                            $scheme = is_array($parsedReturn) ? strtolower((string) ($parsedReturn['scheme'] ?? '')) : '';
                            if (
                                !is_array($parsedReturn)
                                || ($scheme !== 'https' && $scheme !== 'http')
                                || empty($parsedReturn['host'])
                                || isset($parsedReturn['user'])
                                || isset($parsedReturn['pass'])
                                || isset($parsedReturn['fragment'])
                            ) {
                                throw new InvalidArgumentException('Checkout payment_url redirect parameter must be a valid http(s):// URL without userinfo or fragment.');
                            }
                        }
                    }
                }
            }
        }

        return $url;
    }

    public static function isValidPaymentUrl(string $url, ?string $expectedInvoiceId = null): bool
    {
        try {
            self::validatePaymentUrl($url, $expectedInvoiceId);

            return true;
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    /**
     * Extract the validated invoice ID segment from a verified Hosted Checkout URL.
     *
     * @throws InvalidArgumentException
     */
    public static function extractCheckoutInvoiceId(string $url): string
    {
        self::validatePaymentUrl($url);
        if (preg_match(self::CHECKOUT_URL_RE, $url, $matches) !== 1) {
            throw new InvalidArgumentException('Checkout payment_url failed invoice ID extraction.');
        }

        return $matches[1];
    }

    /**
     * Strictly validate a Paymos invoice resource ID segment (1..128 ASCII [A-Za-z0-9_-], no credentials).
     *
     * @throws InvalidArgumentException
     */
    public static function validateInvoiceId(string $invoiceId): string
    {
        if (preg_match(self::INVOICE_ID_RE, $invoiceId) !== 1) {
            throw new InvalidArgumentException('invoice_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens.');
        }
        if (Redactor::containsEmbeddedKeyPrefix($invoiceId) || Redactor::redactSecrets($invoiceId) !== $invoiceId) {
            throw new InvalidArgumentException('invoice_id must never contain Paymos API or webhook keys.');
        }

        return $invoiceId;
    }

    /**
     * Strictly validate a prefixed inv_* invoice identifier.
     *
     * @throws InvalidArgumentException
     */
    public static function validatePrefixedInvoiceId(string $invoiceId): string
    {
        $clean = self::validateInvoiceId($invoiceId);
        if (preg_match(self::PREFIXED_INVOICE_ID_RE, $clean) !== 1) {
            throw new InvalidArgumentException('invoice_id must start with "inv_" followed by 1..124 identifier characters.');
        }

        return $clean;
    }

    /**
     * Strictly validate a prefixed prj_* project identifier.
     *
     * @throws InvalidArgumentException
     */
    public static function validateProjectId(string $projectId): string
    {
        if (preg_match(self::PREFIXED_PROJECT_ID_RE, $projectId) !== 1) {
            throw new InvalidArgumentException('project_id must start with "prj_" followed by 1..124 identifier characters.');
        }
        if (Redactor::containsEmbeddedKeyPrefix($projectId) || Redactor::redactSecrets($projectId) !== $projectId) {
            throw new InvalidArgumentException('project_id must never contain Paymos credentials.');
        }

        return $projectId;
    }

    /**
     * Strictly validate a generic Paymos resource identifier.
     *
     * @throws InvalidArgumentException
     */
    public static function validateResourceId(string $id, string $name = 'resource_id'): string
    {
        if (preg_match(self::RESOURCE_ID_RE, $id) !== 1) {
            throw new InvalidArgumentException("Invalid Paymos {$name} format.");
        }
        if (Redactor::containsEmbeddedKeyPrefix($id) || Redactor::redactSecrets($id) !== $id) {
            throw new InvalidArgumentException("Paymos {$name} must never contain credentials.");
        }

        return $id;
    }

    public static function isValidNonNegativeDecimal(mixed $value): bool
    {
        return is_string($value) && preg_match(self::NON_NEGATIVE_DECIMAL_RE, $value) === 1;
    }

    public static function isValidPositiveDecimal(mixed $value): bool
    {
        return self::isValidNonNegativeDecimal($value) && preg_match('/[1-9]/', (string) $value) === 1;
    }

    /**
     * Format and validate a strictly positive invoice amount to exact minor units of $currency.
     *
     * @throws InvalidArgumentException
     */
    public static function formatAmountForCurrency(mixed $amount, string $currency): string
    {
        $cleanCurrency = strtoupper(trim($currency));
        $minorUnits = Constants::currencyMinorUnits($cleanCurrency);
        if ($minorUnits === null) {
            throw new InvalidArgumentException(
                'Unsupported currency: must be one of the 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.'
            );
        }

        if (is_bool($amount)) {
            throw new InvalidArgumentException('Amount must be a numeric string, int, or float (not bool).');
        }

        if (is_string($amount)) {
            if ($amount === '' || $amount !== trim($amount) || !self::isValidPositiveDecimal($amount)) {
                throw new InvalidArgumentException('Amount must be a strictly positive canonical decimal string.');
            }
            $raw = $amount;
        } elseif (is_int($amount)) {
            if ($amount <= 0) {
                throw new InvalidArgumentException('Amount must be strictly positive.');
            }
            $raw = (string) $amount;
        } elseif (is_float($amount)) {
            if (!is_finite($amount) || $amount <= 0.0 || $amount >= 1e20) {
                throw new InvalidArgumentException('Amount must be a finite strictly positive number.');
            }
            $raw = number_format($amount, $minorUnits, '.', '');
            if (!self::isValidPositiveDecimal($raw)) {
                throw new InvalidArgumentException('Amount rounds to zero for currency precision.');
            }
        } else {
            throw new InvalidArgumentException('Amount must be a numeric string, int, or float.');
        }

        if (str_contains($raw, '.')) {
            [$intPart, $fracPart] = explode('.', $raw, 2);
            if ($minorUnits === 0) {
                if (trim($fracPart, '0') !== '') {
                    throw new InvalidArgumentException("Currency {$cleanCurrency} does not allow fractional minor units.");
                }

                return $intPart;
            }
            if (strlen($fracPart) > $minorUnits) {
                $trimmedFrac = rtrim($fracPart, '0');
                if (strlen($trimmedFrac) > $minorUnits) {
                    throw new InvalidArgumentException("Amount exceeds {$minorUnits} decimal places for {$cleanCurrency}.");
                }
                $fracPart = $trimmedFrac;
            }

            return $intPart . '.' . str_pad($fracPart, $minorUnits, '0', STR_PAD_RIGHT);
        }

        if ($minorUnits === 0) {
            return $raw;
        }

        return $raw . '.' . str_repeat('0', $minorUnits);
    }

    public static function decimalStringsEqual(string $a, string $b): bool
    {
        if (!self::isValidNonNegativeDecimal($a) || !self::isValidNonNegativeDecimal($b)) {
            return false;
        }

        return self::normalizeDecimal($a) === self::normalizeDecimal($b);
    }

    public static function normalizeDecimal(string $value): string
    {
        if (!str_contains($value, '.')) {
            return $value;
        }
        [$intPart, $fracPart] = explode('.', $value, 2);
        $fracPart = rtrim($fracPart, '0');

        return $fracPart === '' ? $intPart : ($intPart . '.' . $fracPart);
    }

    // -------------------------------------------------------------------------
    // System (unsigned GET /v1/time)
    // -------------------------------------------------------------------------

    /**
     * Query canonical Paymos server time via unsigned GET /v1/time -> {"server_time": <int64>}.
     *
     * @return array{server_time:int}
     * @throws PaymosException
     */
    public function getTime(): array
    {
        $response = $this->request('GET', '/v1/time', null, [], false);
        if (
            !isset($response['server_time'])
            || !is_int($response['server_time'])
            || $response['server_time'] <= 0
            || $response['server_time'] > Constants::MAX_UNIX_TIMESTAMP
        ) {
            throw PaymosException::fromMessage(
                502,
                'invalid_upstream_payload',
                'Paymos API time response is missing a valid integer server_time.'
            );
        }

        return ['server_time' => $response['server_time']];
    }

    // -------------------------------------------------------------------------
    // Invoices (requires Payment key pk_live_* / pk_test_*)
    // -------------------------------------------------------------------------

    /**
     * Build and validate the strict 8-field payload for POST /v1/invoices.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws InvalidArgumentException
     */
    public function buildInvoicePayload(array $params): array
    {
        foreach (array_keys($params) as $field) {
            if (!is_string($field) || !in_array($field, Constants::INVOICE_CREATE_ALLOWED_FIELDS, true)) {
                throw new InvalidArgumentException(
                    'POST /v1/invoices rejects unknown field "' . Redactor::sanitizeForDisplay((string) $field) . '".'
                );
            }
        }

        if (array_key_exists('project_id', $params) && $params['project_id'] !== null) {
            if (!is_string($params['project_id'])) {
                throw new InvalidArgumentException('project_id must be a string.');
            }
            $rawProjectId = trim($params['project_id']);
        } else {
            $rawProjectId = $this->projectId;
        }
        $projectId = self::validateProjectId($rawProjectId);

        if (!isset($params['currency']) || !is_string($params['currency'])) {
            throw new InvalidArgumentException('Invoice currency is required.');
        }
        $currency = strtoupper(trim($params['currency']));
        if (!Constants::isSupportedCurrency($currency)) {
            throw new InvalidArgumentException('Unsupported Paymos currency.');
        }

        if (!array_key_exists('amount', $params)) {
            throw new InvalidArgumentException('Invoice amount is required.');
        }
        $amount = self::formatAmountForCurrency($params['amount'], $currency);

        if (!isset($params['external_order_id']) || !is_string($params['external_order_id'])) {
            throw new InvalidArgumentException('Invoice external_order_id is required.');
        }
        $externalOrderId = trim($params['external_order_id']);
        if (
            $externalOrderId === ''
            || strlen($externalOrderId) > 128
            || Redactor::containsControlChar($externalOrderId)
            || str_starts_with(strtolower($externalOrderId), 'wgt_')
            || Redactor::containsAnchoredSecretPrefix($externalOrderId)
        ) {
            throw new InvalidArgumentException(
                'external_order_id must be 1..128 characters without controls, "wgt_" prefix, or secret prefixes.'
            );
        }

        $payload = [
            'project_id'        => $projectId,
            'amount'            => $amount,
            'currency'          => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (array_key_exists('network', $params) && $params['network'] !== null && $params['network'] !== '') {
            if (!is_string($params['network'])) {
                throw new InvalidArgumentException('Invoice network must be a string.');
            }
            if (!Constants::isCryptoCurrency($currency)) {
                throw new InvalidArgumentException('network may only be set on crypto-priced invoices.');
            }
            $network = strtoupper(trim($params['network']));
            if (!Constants::isDepositNetwork($network)) {
                throw new InvalidArgumentException('Unsupported Paymos deposit network.');
            }
            $payload['network'] = $network;
        }

        if (array_key_exists('customer_fee_percent', $params) && $params['customer_fee_percent'] !== null && $params['customer_fee_percent'] !== '') {
            if (is_bool($params['customer_fee_percent'])) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $feePercent = filter_var(
                $params['customer_fee_percent'],
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => 0, 'max_range' => 100]]
            );
            if (!is_int($feePercent)) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $payload['customer_fee_percent'] = $feePercent;
        }

        if (array_key_exists('client_id', $params) && $params['client_id'] !== null && $params['client_id'] !== '') {
            if (!is_string($params['client_id'])) {
                throw new InvalidArgumentException('client_id must be a string.');
            }
            $clientId = trim($params['client_id']);
            if (
                $clientId === ''
                || Redactor::containsControlChar($clientId)
                || Redactor::utf16Length($clientId) > 200
                || Redactor::containsAnchoredSecretPrefix($clientId)
            ) {
                throw new InvalidArgumentException('client_id must be 1..200 UTF-16 code units without controls or secrets.');
            }
            $payload['client_id'] = $clientId;
        }

        if (array_key_exists('products', $params) && $params['products'] !== null) {
            if (!is_array($params['products']) || !array_is_list($params['products']) || $params['products'] === [] || count($params['products']) > 50) {
                throw new InvalidArgumentException('Invoice products must contain 1 to 50 items when provided.');
            }
            $sanitizedProducts = [];
            foreach ($params['products'] as $item) {
                if (!is_array($item)) {
                    throw new InvalidArgumentException('Each product item must be an object.');
                }
                foreach (array_keys($item) as $pField) {
                    if (!is_string($pField) || !in_array($pField, Constants::INVOICE_PRODUCT_ALLOWED_FIELDS, true)) {
                        throw new InvalidArgumentException('Product item contains an unsupported field.');
                    }
                }
                $title = isset($item['title']) && is_string($item['title']) ? trim($item['title']) : '';
                if (
                    $title === ''
                    || Redactor::containsControlChar($title)
                    || Redactor::utf8Length($title) > 200
                ) {
                    throw new InvalidArgumentException('Each product item requires a valid title (1..200 chars).');
                }
                if (is_bool($item['quantity'] ?? null) || !is_int($item['quantity'] ?? null) || $item['quantity'] < 1 || $item['quantity'] > 2147483647) {
                    throw new InvalidArgumentException('Each product item requires an integer quantity >= 1.');
                }
                $rawUnit = $item['unit_amount'] ?? null;
                if (!is_string($rawUnit) || $rawUnit !== trim($rawUnit) || !self::isValidNonNegativeDecimal($rawUnit)) {
                    throw new InvalidArgumentException('Each product item requires a canonical decimal unit_amount string.');
                }

                $cleanItem = [
                    'title'       => $title,
                    'quantity'    => $item['quantity'],
                    'unit_amount' => $rawUnit,
                ];
                if (array_key_exists('description', $item) && $item['description'] !== null) {
                    if (!is_string($item['description'])) {
                        throw new InvalidArgumentException('Product description must be a string.');
                    }
                    $desc = trim($item['description']);
                    if ($desc !== '') {
                        if (Redactor::containsControlChar($desc) || Redactor::utf8Length($desc) > 2000) {
                            throw new InvalidArgumentException('Product description must be <= 2000 chars without controls.');
                        }
                        $cleanItem['description'] = $desc;
                    }
                }
                $sanitizedProducts[] = $cleanItem;
            }
            $payload['products'] = $sanitizedProducts;
        }

        return $payload;
    }

    /**
     * Create a Hosted Checkout invoice via POST /v1/invoices.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosException
     */
    public function createInvoice(array $params): array
    {
        $payload = $this->buildInvoicePayload($params);
        $response = $this->request('POST', '/v1/invoices', $payload, [], true);
        self::assertSafeResponseCheckoutUrl($response, true);

        return $response;
    }

    /**
     * Fetch authoritative invoice state via GET /v1/invoices/{id} (used for reverse-verification).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosException
     */
    public function getInvoice(string $invoiceId): array
    {
        $cleanId = self::validatePrefixedInvoiceId($invoiceId);
        $response = $this->request('GET', '/v1/invoices/' . Signer::encodePathSegment($cleanId), null, [], true);
        self::assertSafeResponseCheckoutUrl($response, false);

        return $response;
    }

    /**
     * Cancel an open awaiting_client invoice via POST /v1/invoices/{id}/cancel.
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosException
     */
    public function cancelInvoice(string $invoiceId, string $reason): array
    {
        $cleanId = self::validatePrefixedInvoiceId($invoiceId);
        $cleanReason = self::validateCancellationReason($reason);

        $response = $this->request(
            'POST',
            '/v1/invoices/' . Signer::encodePathSegment($cleanId) . '/cancel',
            ['reason' => $cleanReason],
            [],
            true
        );
        self::assertSafeResponseCheckoutUrl($response, false);

        return $response;
    }

    // -------------------------------------------------------------------------
    // Refunds (requires Payment key pk_*)
    // -------------------------------------------------------------------------

    /**
     * Create a server-calculated full or overpayment refund via POST /v1/refunds.
     *
     * @param array<string, mixed> $extraParams Checked to reject forbidden server-calculated fields.
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosException
     */
    public function createRefund(string $invoiceId, string $mode, string $externalOrderId, array $extraParams = []): array
    {
        foreach (Constants::REFUND_FORBIDDEN_FIELDS as $forbidden) {
            if (array_key_exists($forbidden, $extraParams)) {
                throw new InvalidArgumentException("Refund requests must not specify server-calculated field \"{$forbidden}\".");
            }
        }
        if ($extraParams !== []) {
            throw new InvalidArgumentException('Refund requests accept only invoice_id, mode, and external_order_id.');
        }

        $cleanInvoiceId = self::validatePrefixedInvoiceId($invoiceId);
        $cleanMode = strtolower(trim($mode));
        if (!in_array($cleanMode, Constants::REFUND_MODES, true)) {
            throw new InvalidArgumentException('Refund mode must be "full" or "overpayment".');
        }
        $cleanOrderId = trim($externalOrderId);
        if (
            $cleanOrderId === ''
            || Redactor::utf16Length($cleanOrderId) > 200
            || Redactor::containsControlChar($cleanOrderId)
            || Redactor::containsAnchoredSecretPrefix($cleanOrderId)
        ) {
            throw new InvalidArgumentException('Refund external_order_id is required (1..200 UTF-16 code units).');
        }

        return $this->request(
            'POST',
            '/v1/refunds',
            [
                'invoice_id'        => $cleanInvoiceId,
                'mode'              => $cleanMode,
                'external_order_id' => $cleanOrderId,
            ],
            [],
            true
        );
    }

    /**
     * Fetch a refund by withdrawal_id via GET /v1/refunds/{id}.
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosException
     */
    public function getRefund(string $refundId): array
    {
        $cleanId = self::validateResourceId($refundId, 'refund_id');

        return $this->request('GET', '/v1/refunds/' . Signer::encodePathSegment($cleanId), null, [], true);
    }

    // -------------------------------------------------------------------------
    // Hardened transport layer (TLS 1.2+, no redirects, 1 MiB response cap)
    // -------------------------------------------------------------------------

    /**
     * Build hardened cURL options (TLS 1.2+, redirects disabled, strict peer/host verification).
     *
     * @param array<string, string> $headers
     * @return array<int, mixed>
     */
    public function buildCurlOptions(string $method, string $url, array $headers, string $body): array
    {
        if (!defined('CURLOPT_URL')) {
            return [];
        }

        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $options = [
            CURLOPT_URL            => $url,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT        => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeoutSeconds),
        ];

        if (defined('CURLOPT_SSLVERSION') && defined('CURL_SSLVERSION_TLSv1_2')) {
            $options[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2;
        }
        $isHttpLoopback = $this->allowLoopback && str_starts_with($this->baseUrl, 'http://');
        if ($isHttpLoopback) {
            if (defined('CURLOPT_PROTOCOLS_STR')) {
                $options[CURLOPT_PROTOCOLS_STR] = 'http';
                if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
                    $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'http';
                }
            } elseif (defined('CURLPROTO_HTTP')) {
                $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP;
                if (defined('CURLOPT_REDIR_PROTOCOLS')) {
                    $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTP;
                }
            }
        } else {
            if (defined('CURLOPT_PROTOCOLS_STR')) {
                $options[CURLOPT_PROTOCOLS_STR] = 'https';
                if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
                    $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
                }
            } elseif (defined('CURLPROTO_HTTPS')) {
                $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
                if (defined('CURLOPT_REDIR_PROTOCOLS')) {
                    $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
                }
            }
        }
        if ($body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        return $options;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<string, mixed>      $queryParams
     * @return array<int|string, mixed>
     * @throws InvalidArgumentException|PaymosException
     */
    private function request(
        string $method,
        string $path,
        ?array $payload,
        array $queryParams,
        bool $authenticated
    ): array {
        $upperMethod = strtoupper(trim($method));
        $validPath = Signer::validateApiPath($path);
        $query = Signer::canonicalizeQuery($queryParams);
        $body = $payload !== null
            ? json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)
            : '';

        if ($authenticated) {
            if (!$this->hasCredentials() || $this->keyMeta === null) {
                throw PaymosException::fromMessage(
                    401,
                    'missing_api_credentials',
                    'Paymos API credentials are not configured.'
                );
            }
            Signer::validateKeyForRoute($this->keyMeta, $validPath);
        } elseif (!Signer::isUnsignedRoute($validPath)) {
            throw new InvalidArgumentException('Only GET /v1/time may be invoked without HMAC-SHA256 signing.');
        }

        $url = $this->baseUrl . $validPath . $query;
        $attempt = 0;

        while (true) {
            $headers = [
                'Accept'          => 'application/json',
                'Accept-Encoding' => 'identity',
                'User-Agent'      => Constants::userAgent(),
            ];

            if ($body !== '') {
                $headers['Content-Type'] = 'application/json; charset=utf-8';
            } elseif (in_array($upperMethod, ['POST', 'PUT', 'PATCH'], true)) {
                $headers['Content-Length'] = '0';
            }

            if ($authenticated) {
                $timestamp = ($this->clock)();
                $signed = Signer::signRequest(
                    $this->apiKey,
                    $this->apiSecret,
                    $timestamp,
                    $upperMethod,
                    $validPath,
                    $query,
                    $body
                );
                $headers[Constants::AUTHORIZATION_HEADER] = $signed['headers'][Constants::AUTHORIZATION_HEADER];
                $headers[Constants::REQUEST_TIMESTAMP_HEADER] = $signed['headers'][Constants::REQUEST_TIMESTAMP_HEADER];
            }

            $responseHeaders = [];
            try {
                if ($this->transport !== null) {
                    $result = ($this->transport)($upperMethod, $url, $headers, $body);
                    $status = (int) ($result['status'] ?? 0);
                    $rawBody = (string) ($result['body'] ?? '');
                    if (isset($result['headers']) && is_array($result['headers'])) {
                        foreach ($result['headers'] as $hk => $hv) {
                            if (is_string($hk) && is_scalar($hv)) {
                                $responseHeaders[strtolower(trim($hk))] = trim((string) $hv);
                            }
                        }
                    }
                    if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
                        throw PaymosException::fromMessage(
                            502,
                            'response_too_large',
                            'Upstream API response exceeded the 1 MiB safety limit.'
                        );
                    }
                } elseif (function_exists('curl_init')) {
                    [$status, $rawBody, $responseHeaders] = $this->executeCurl(
                        $this->buildCurlOptions($upperMethod, $url, $headers, $body)
                    );
                } else {
                    [$status, $rawBody, $responseHeaders] = $this->executeStream($upperMethod, $url, $headers, $body);
                }
            } catch (PaymosException $e) {
                if (
                    $e->getErrorCode() === 'upstream_transport_error'
                    && $attempt < $this->maxRetries
                    && in_array($upperMethod, self::IDEMPOTENT_RETRY_METHODS, true)
                ) {
                    $this->sleepBeforeRetry($attempt, null);
                    $attempt++;
                    continue;
                }
                throw $e;
            }

            if ($status >= 300 && $status < 400) {
                throw PaymosException::fromMessage(
                    502,
                    'redirect_blocked',
                    'Upstream HTTP redirects are not permitted.'
                );
            }

            if (isset($responseHeaders['content-encoding'])) {
                $encoding = strtolower(trim($responseHeaders['content-encoding']));
                if ($encoding !== '' && $encoding !== 'identity') {
                    throw PaymosException::fromMessage(
                        502,
                        'unsupported_content_encoding',
                        'Upstream API returned an unexpected compressed Content-Encoding.'
                    );
                }
            }

            if (
                $status === 429
                && $attempt < $this->maxRetries
                && in_array($upperMethod, self::RATE_LIMIT_RETRY_METHODS, true)
            ) {
                $this->sleepBeforeRetry($attempt, self::parseRetryAfterMs($responseHeaders, ($this->clock)()));
                $attempt++;
                continue;
            }

            if (
                $status >= 500
                && $status <= 599
                && $attempt < $this->maxRetries
                && in_array($upperMethod, self::IDEMPOTENT_RETRY_METHODS, true)
            ) {
                $this->sleepBeforeRetry($attempt, self::parseRetryAfterMs($responseHeaders, ($this->clock)()));
                $attempt++;
                continue;
            }

            if ($status < 200 || $status >= 300) {
                $explicitSecrets = array_values(array_filter([$this->apiKey, $this->apiSecret]));
                throw new PaymosException(
                    ProblemDetails::fromUpstream($status, $rawBody, $explicitSecrets)
                );
            }

            if (trim($rawBody) === '') {
                throw PaymosException::fromMessage(
                    502,
                    'empty_upstream_response',
                    'Paymos API returned an empty response body.'
                );
            }

            if (preg_match('//u', $rawBody) !== 1) {
                throw PaymosException::fromMessage(
                    502,
                    'invalid_upstream_json',
                    'Paymos API returned non-UTF-8 response bytes.'
                );
            }

            try {
                $rawShape = json_decode($rawBody, false, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
                $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                throw PaymosException::fromMessage(
                    502,
                    'invalid_upstream_json',
                    'Paymos API returned malformed JSON.'
                );
            }

            if (!$rawShape instanceof stdClass || !is_array($decoded)) {
                throw PaymosException::fromMessage(
                    502,
                    'invalid_upstream_payload',
                    'Paymos API returned a non-object JSON payload.'
                );
            }

            return $decoded;
        }
    }

    /**
     * @param array<int, mixed> $options
     * @return array{0:int, 1:string, 2:array<string, string>}
     * @throws PaymosException
     */
    private function executeCurl(array $options): array
    {
        $ch = curl_init();
        if ($ch === false) {
            throw PaymosException::fromMessage(502, 'transport_init_failed', 'Failed to initialize HTTPS client.');
        }

        $buffer = '';
        $bytesReceived = 0;
        $overflowed = false;
        $responseHeaders = [];

        $options[CURLOPT_HEADERFUNCTION] = static function ($handle, string $headerLine) use (&$responseHeaders): int {
            $len = strlen($headerLine);
            $colonPos = strpos($headerLine, ':');
            if ($colonPos !== false) {
                $hName = strtolower(trim(substr($headerLine, 0, $colonPos)));
                $hVal = trim(substr($headerLine, $colonPos + 1));
                if ($hName !== '') {
                    $responseHeaders[$hName] = $hVal;
                }
            }

            return $len;
        };

        $options[CURLOPT_WRITEFUNCTION] = static function ($handle, string $chunk) use (&$buffer, &$bytesReceived, &$overflowed): int {
            $len = strlen($chunk);
            if ($bytesReceived + $len > self::MAX_RESPONSE_BYTES) {
                $overflowed = true;

                return 0;
            }
            $buffer .= $chunk;
            $bytesReceived += $len;

            return $len;
        };

        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        if (\PHP_VERSION_ID < 80500) {
            curl_close($ch);
        }

        if ($overflowed) {
            throw PaymosException::fromMessage(
                502,
                'response_too_large',
                'Upstream API response exceeded the 1 MiB safety limit.'
            );
        }
        if ($ok === false || $errno !== 0) {
            throw PaymosException::fromMessage(
                502,
                'upstream_transport_error',
                'HTTPS transport error while contacting Paymos API.'
            );
        }

        return [$status, $buffer, $responseHeaders];
    }

    /**
     * @param array<string, string> $headers
     * @return array{0:int, 1:string, 2:array<string, string>}
     * @throws PaymosException
     */
    private function executeStream(string $method, string $url, array $headers, string $body): array
    {
        $headerLines = [];
        $hasConnection = false;
        foreach ($headers as $name => $value) {
            if (Redactor::containsControlChar($name) || Redactor::containsControlChar($value)) {
                throw new InvalidArgumentException('HTTP header contains invalid control characters.');
            }
            if (strtolower(trim($name)) === 'connection') {
                $hasConnection = true;
            }
            $headerLines[] = $name . ': ' . $value;
        }
        if (!$hasConnection) {
            $headerLines[] = 'Connection: close';
        }

        $sslOptions = [
            'verify_peer'      => true,
            'verify_peer_name' => true,
        ];
        if (defined('STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT')) {
            $crypto = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
            if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
                $crypto |= STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
            }
            $sslOptions['crypto_method'] = $crypto;
        }

        $context = stream_context_create([
            'http' => [
                'method'           => $method,
                'header'           => implode("\r\n", $headerLines),
                'content'          => $body,
                'timeout'          => $this->timeoutSeconds,
                'ignore_errors'    => true,
                'follow_location'  => 0,
                'max_redirects'    => 0,
                'protocol_version' => 1.1,
            ],
            'ssl' => $sslOptions,
        ]);

        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            throw PaymosException::fromMessage(
                502,
                'upstream_transport_error',
                'HTTPS transport error while contacting Paymos API.'
            );
        }

        $rawBody = stream_get_contents($stream, self::MAX_RESPONSE_BYTES + 1);
        $meta = stream_get_meta_data($stream);
        fclose($stream);

        if (!empty($meta['timed_out'])) {
            throw PaymosException::fromMessage(
                502,
                'upstream_transport_error',
                'HTTPS transport timed out while reading response from Paymos API.'
            );
        }
        if (!is_string($rawBody)) {
            throw PaymosException::fromMessage(
                502,
                'upstream_transport_error',
                'Failed reading response from Paymos API.'
            );
        }
        if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
            throw PaymosException::fromMessage(
                502,
                'response_too_large',
                'Upstream API response exceeded the 1 MiB safety limit.'
            );
        }

        $status = 0;
        $responseHeaders = [];
        $wrapperData = $meta['wrapper_data'] ?? [];
        if (is_array($wrapperData)) {
            foreach ($wrapperData as $line) {
                if (!is_string($line)) {
                    continue;
                }
                if (preg_match('/\AHTTP\/\d(?:\.\d)?\s+(\d{3})\b/', $line, $m) === 1) {
                    $status = (int) $m[1];
                } elseif (str_contains($line, ':')) {
                    [$hName, $hVal] = explode(':', $line, 2);
                    $responseHeaders[strtolower(trim($hName))] = trim($hVal);
                }
            }
        }

        return [$status, $rawBody, $responseHeaders];
    }

    private function sleepBeforeRetry(int $attempt, ?int $retryAfterMs): void
    {
        $backoffMs = $this->baseDelayMs * (1 << $attempt);
        $delayMs = $retryAfterMs !== null ? min(15000, max(0, $retryAfterMs)) : $backoffMs;
        ($this->sleeper)($delayMs);
    }

    /**
     * @param array<string, string> $headers
     */
    public static function parseRetryAfterMs(array $headers, ?int $nowSeconds = null): ?int
    {
        foreach ($headers as $name => $value) {
            if (strtolower(trim($name)) !== 'retry-after') {
                continue;
            }
            $trimmed = trim($value);
            if ($trimmed === '') {
                return null;
            }
            if (preg_match('/\A(?:0|[1-9][0-9]{0,5})\z/', $trimmed) === 1) {
                return min(15000, ((int) $trimmed) * 1000);
            }
            $utc = new DateTimeZone('UTC');
            $formats = [
                'D, d M Y H:i:s \G\M\T',
                'l, d-M-y H:i:s \G\M\T',
                'D M j H:i:s Y',
            ];
            foreach ($formats as $fmt) {
                $dt = DateTimeImmutable::createFromFormat('!' . $fmt, $trimmed, $utc);
                $errors = DateTimeImmutable::getLastErrors();
                $hasErrors = is_array($errors) && (($errors['warning_count'] ?? 0) > 0 || ($errors['error_count'] ?? 0) > 0);
                if ($dt instanceof DateTimeImmutable && !$hasErrors) {
                    $now = $nowSeconds ?? time();
                    $deltaSec = max(0, $dt->getTimestamp() - $now);

                    return min(15000, $deltaSec * 1000);
                }
            }
        }

        return null;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function validateCancellationReason(string $reason): string
    {
        if (Redactor::containsControlChar($reason)) {
            throw new InvalidArgumentException('Cancellation reason must not contain control characters or invalid UTF-8.');
        }
        $clean = trim($reason);
        $codepoints = Redactor::utf8Length($clean);
        $utf16Units = Redactor::utf16Length($clean);
        if ($clean === '' || $codepoints < 1 || $codepoints > 500 || $utf16Units > 500) {
            throw new InvalidArgumentException('Cancellation reason must be between 1 and 500 codepoints.');
        }

        return $clean;
    }

    /**
     * @param array<string, mixed> $response
     * @throws PaymosException
     */
    private static function assertSafeResponseCheckoutUrl(array $response, bool $required): void
    {
        if (!array_key_exists('payment_url', $response) || $response['payment_url'] === null) {
            if ($required) {
                throw PaymosException::fromMessage(
                    502,
                    'untrusted_checkout_url',
                    'Paymos API response is missing a verified Hosted Checkout payment_url.'
                );
            }

            return;
        }

        if (!is_string($response['payment_url'])) {
            throw PaymosException::fromMessage(
                502,
                'untrusted_checkout_url',
                'Paymos API returned a non-string Hosted Checkout payment_url.'
            );
        }

        if ($response['payment_url'] === '') {
            if ($required) {
                throw PaymosException::fromMessage(
                    502,
                    'untrusted_checkout_url',
                    'Paymos API response is missing a verified Hosted Checkout payment_url.'
                );
            }

            return;
        }

        $expectedInvoiceId = (isset($response['invoice_id']) && is_string($response['invoice_id']) && trim($response['invoice_id']) !== '')
            ? trim($response['invoice_id'])
            : null;

        try {
            self::validatePaymentUrl($response['payment_url'], $expectedInvoiceId);
        } catch (InvalidArgumentException) {
            throw PaymosException::fromMessage(
                502,
                'untrusted_checkout_url',
                'Paymos API returned an untrusted or mismatched Hosted Checkout URL.'
            );
        }
    }
}

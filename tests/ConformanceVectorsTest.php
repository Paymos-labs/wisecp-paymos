<?php

/**
 * Conformance Vector, Catalog, Route Policy & Payment URL Validation Tests.
 * Pins all 20 canonical vectors from contract.json and protocol invariants without
 * hardcoding any release version string.
 *
 * @package Paymos\Wisecp\Tests
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp\Tests;

use InvalidArgumentException;
use Paymos\Wisecp\Client;
use Paymos\Wisecp\Constants;
use Paymos\Wisecp\ProblemDetails;
use Paymos\Wisecp\Redactor;
use Paymos\Wisecp\Signer;
use Paymos\Wisecp\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class ConformanceVectorsTest extends TestCase
{
    private const CONTRACT_LF_SHA256 = 'd1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975';

    /** @var array<string, mixed> */
    private static array $contract = [];

    /**
     * @return array<string, mixed>
     */
    private static function contract(): array
    {
        if (self::$contract === []) {
            $raw = file_get_contents(__DIR__ . '/fixtures/contract.json');
            self::assertIsString($raw);
            /** @var array<string, mixed> $decoded */
            $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
            self::$contract = $decoded;
        }

        return self::$contract;
    }

    public function testContractJsonLfSha256MatchesCanonicalFixture(): void
    {
        $raw = file_get_contents(__DIR__ . '/fixtures/contract.json');
        self::assertIsString($raw);
        $normalized = str_replace("\r\n", "\n", $raw);
        self::assertSame(self::CONTRACT_LF_SHA256, hash('sha256', $normalized));
    }

    public function testVersionMetadataIsSemVerAndSynchronizedAcrossConstantsAndConfig(): void
    {
        self::assertMatchesRegularExpression('/\A\d+\.\d+\.\d+\z/', Constants::PLUGIN_VERSION);
        self::assertSame('paymos-wisecp/' . Constants::PLUGIN_VERSION, Constants::userAgent());

        $config = require dirname(__DIR__) . '/coremio/modules/Payment/Paymos/config.php';
        self::assertIsArray($config);
        self::assertSame(Constants::PLUGIN_VERSION, $config['meta']['version'] ?? null);

        $composerRaw = file_get_contents(dirname(__DIR__) . '/composer.json');
        self::assertIsString($composerRaw);
        $composer = json_decode($composerRaw, true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('paymos/wisecp-paymos', $composer['name'] ?? null);
        self::assertArrayNotHasKey('version', $composer);
        self::assertSame('https://paymos.io', $composer['homepage'] ?? null);
    }

    public function testVector01PostSigning(): void
    {
        $vec = self::contract()['vectors']['post_signing'];
        $signed = Signer::signRequest(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );

        self::assertSame($vec['body_sha256'], $signed['body_hash']);
        self::assertSame('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', $signed['signature']);
        self::assertSame($vec['signature'], $signed['signature']);
        self::assertSame($vec['authorization'], $signed['authorization']);
        self::assertSame($vec['timestamp'], $signed['headers']['X-Request-Timestamp']);
    }

    public function testVector02PostEmptyBodySigning(): void
    {
        $vec = self::contract()['vectors']['post_empty_body_signing'];
        $signed = Signer::signRequest(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );

        // Empty body MUST hash to "" (NEVER sha256("") = e3b0c442...)
        self::assertSame('', $signed['body_hash']);
        self::assertNotSame(hash('sha256', ''), $signed['body_hash']);
        self::assertSame('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', $signed['signature']);
        self::assertSame($vec['signature'], $signed['signature']);
        self::assertSame($vec['authorization'], $signed['authorization']);
    }

    public function testVector03GetQuerySigningEncodeBeforeSort(): void
    {
        $vec = self::contract()['vectors']['get_query_signing'];

        $signedFromStr = Signer::signRequest(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );
        $signedFromMap = Signer::signRequest(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            [
                'status'     => ['paid_over', 'paid'],
                'project_id' => 'prj/a',
                'limit'      => 50,
            ],
            ''
        );

        self::assertSame('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', $signedFromStr['signature']);
        self::assertSame($vec['signature'], $signedFromStr['signature']);
        self::assertSame($vec['signature'], $signedFromMap['signature']);

        // Verify RFC 3986 encode-before-sort: '%2F' (0x25) sorts BEFORE '-' (0x2D)
        self::assertSame('?tag=%2Fslash&tag=-dash', Signer::canonicalizeQuery(['tag' => ['-dash', '/slash']]));
    }

    public function testVector04CanonicalWebhookWithDualV1(): void
    {
        $vec = self::contract()['vectors']['webhook'];
        $computed = WebhookVerifier::signPayload($vec['secret'], (int) $vec['timestamp'], $vec['raw_body']);
        self::assertSame('8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', $computed);
        self::assertSame($vec['signature'], $computed);

        $detailed = WebhookVerifier::verifyDetailed(
            $vec['raw_body'],
            $vec['header'],
            $vec['secret'],
            null,
            (int) $vec['tolerance_seconds'],
            (int) $vec['now']
        );
        self::assertTrue($detailed['valid']);
        self::assertSame(1, $detailed['matched_index']);
        self::assertSame(2, $detailed['signature_count']);

        $event = WebhookVerifier::verifyAndDecode(
            $vec['raw_body'],
            $vec['header'],
            $vec['secret'],
            null,
            (int) $vec['tolerance_seconds'],
            (int) $vec['now']
        );
        self::assertSame('evt_123', $event['event_id']);
        self::assertSame('invoice.paid', $event['event_type']);
        self::assertSame('inv_123', $event['data']['invoice_id']);
    }

    public function testVectors05Through20AllSixteenTonWebhooks(): void
    {
        $tonSection = self::contract()['vectors']['ton_webhooks'];
        $secret = (string) $tonSection['secret'];
        $now = (int) $tonSection['now'];
        $vectors = $tonSection['vectors'];

        self::assertCount(16, $vectors);

        foreach ($vectors as $vec) {
            $event = WebhookVerifier::verifyAndDecode(
                $vec['raw_body'],
                $vec['header'],
                $secret,
                null,
                300,
                $now,
                [1, 2]
            );

            self::assertSame($vec['event_id'], $event['event_id'], 'Failed event_id for ' . $vec['name']);
            self::assertSame($vec['event_type'], $event['event_type'], 'Failed event_type for ' . $vec['name']);
            self::assertSame($vec['version'], $event['version'], 'Failed version for ' . $vec['name']);
            self::assertTrue(Constants::isWebhookEvent($event['event_type']));

            foreach ($vec['expect'] as $check) {
                $cursor = $event['data'];
                foreach ($check['path'] as $segment) {
                    self::assertTrue(is_array($cursor) && array_key_exists($segment, $cursor), 'Missing path in ' . $vec['name']);
                    $cursor = $cursor[$segment];
                }
                self::assertSame($check['value'], $cursor, 'Mismatch for ' . $vec['name'] . ' -> ' . implode('.', $check['path']));
            }
        }
    }

    public function testProblemDetailsAndProductsAndRefundContractVectors(): void
    {
        $pd = self::contract()['vectors']['problem_details'];

        $flat = ProblemDetails::fromUpstream(409, json_encode($pd['flat'], JSON_THROW_ON_ERROR));
        self::assertSame(409, $flat->getStatus());
        self::assertSame('conflict', $flat->getCode());
        self::assertSame('Conflict.', $flat->getDetail());
        self::assertSame('client_request_id', $flat->getField());
        self::assertSame('about:blank', $flat->getType());
        self::assertCount(0, $flat->getFieldErrors());

        $multi = ProblemDetails::fromUpstream(400, json_encode($pd['multi'], JSON_THROW_ON_ERROR));
        self::assertSame(400, $multi->getStatus());
        self::assertSame('validation_failed', $multi->getCode());
        self::assertSame('Validation failed.', $multi->getDetail());
        self::assertNull($multi->getField());
        $items = $multi->getFieldErrors();
        self::assertCount(1, $items);
        self::assertSame('field_required', $items[0]['code']);
        self::assertSame('address', $items[0]['field']);
        self::assertSame('Required.', $items[0]['message']);

        $invoices = self::contract()['vectors']['invoices'];
        $capturedBodies = [];
        $responses = [
            $invoices['create_single_product']['response'],
            $invoices['create_multi_product']['response'],
            $invoices['legacy_without_products']['response'],
            $invoices['null_products']['response'],
        ];
        $idx = 0;

        $client = new Client(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            Constants::API_BASE_URL,
            15,
            static function (string $method, string $url, array $headers, string $body) use (&$capturedBodies, &$idx, $responses): array {
                $capturedBodies[] = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
                $resp = $responses[$idx++];

                return [
                    'status' => 201,
                    'body'   => json_encode($resp, JSON_THROW_ON_ERROR),
                ];
            },
            static fn(): int => 1700000000
        );

        foreach (['create_single_product', 'create_multi_product', 'legacy_without_products', 'null_products'] as $name) {
            $res = $client->createInvoice($invoices[$name]['body']);
            self::assertSame($invoices[$name]['response']['invoice_id'], $res['invoice_id']);
            self::assertTrue(Client::isValidPaymentUrl($res['payment_url'], $res['invoice_id']));
        }
        // null products must be omitted on the wire
        self::assertArrayNotHasKey('products', $capturedBodies[3]);

        // Refunds reject all forbidden server-calculated finance fields
        foreach (self::contract()['vectors']['refunds']['create']['rejected_fields'] as $forbiddenField) {
            $threw = false;
            try {
                $client->createRefund('inv_74BPZFhr9qy9Uz2fbRkdJX', 'full', 'refund-order-1', [$forbiddenField => '10.00']);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected createRefund to reject forbidden field {$forbiddenField}");
        }
    }

    public function testCanonicalCatalogInvariants(): void
    {
        // 4 stablecoins vs 1 gold-backed XAUT (never classified as stablecoin)
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI'], Constants::STABLECOIN_ASSETS);
        self::assertSame(['XAUT'], Constants::GOLD_BACKED_ASSETS);
        self::assertTrue(Constants::isStablecoin('USDT'));
        self::assertTrue(Constants::isStablecoin('USD1'));
        self::assertFalse(Constants::isStablecoin('XAUT'));
        self::assertTrue(Constants::isGoldBackedAsset('XAUT'));
        self::assertSame('gold_backed', Constants::assetKind('XAUT'));
        self::assertSame('stablecoin', Constants::assetKind('USDC'));
        self::assertSame(2, Constants::currencyMinorUnits('USDT'));
        self::assertSame(6, Constants::currencyMinorUnits('XAUT'));

        // 13 deposit networks vs 11 withdrawal networks (NEAR and SUI deposit-only)
        self::assertCount(13, Constants::DEPOSIT_NETWORKS);
        self::assertCount(11, Constants::WITHDRAWAL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], Constants::DEPOSIT_ONLY_NETWORKS);
        self::assertTrue(Constants::isDepositNetwork('NEAR'));
        self::assertTrue(Constants::isDepositNetwork('SUI'));
        self::assertFalse(Constants::isWithdrawalNetwork('NEAR'));
        self::assertFalse(Constants::isWithdrawalNetwork('SUI'));

        // Exactly 45 ISO 4217 fiats: 4x0dp, 2x3dp, 39x2dp
        self::assertCount(45, Constants::FIAT_DECIMALS);
        $zeroDp = array_keys(array_filter(Constants::FIAT_DECIMALS, static fn(int $dp): bool => $dp === 0));
        $threeDp = array_keys(array_filter(Constants::FIAT_DECIMALS, static fn(int $dp): bool => $dp === 3));
        $twoDp = array_keys(array_filter(Constants::FIAT_DECIMALS, static fn(int $dp): bool => $dp === 2));
        self::assertSame(['JPY', 'KRW', 'VND', 'CLP'], $zeroDp);
        self::assertSame(['BHD', 'KWD'], $threeDp);
        self::assertCount(39, $twoDp);
        self::assertFalse(Constants::isSupportedCurrency('BTC'));
        self::assertFalse(Constants::isSupportedCurrency('XOF'));
        self::assertFalse(Constants::isSupportedCurrency('ZWL'));

        // Exactly 9 invoice statuses (no paid_late), cancellable strictly ['awaiting_client'], 18 webhook events, 1 MiB cap
        self::assertCount(9, Constants::INVOICE_STATUSES);
        self::assertNotContains('paid_late', Constants::INVOICE_STATUSES);
        self::assertSame(['awaiting_client'], Constants::CANCELLABLE_INVOICE_STATUSES);
        self::assertCount(5, Constants::TERMINAL_INVOICE_STATUSES);
        self::assertCount(18, Constants::WEBHOOK_EVENT_TYPES);
        self::assertContains('invoice.paid_late', Constants::WEBHOOK_EVENT_TYPES);
        self::assertSame(1048576, Constants::MAX_WEBHOOK_BODY_BYTES);
        self::assertSame(1048576, Constants::MAX_API_RESPONSE_BYTES);
    }

    public function testNegativeKeysRoutePolicyAndPaymentUrlAllowlist(): void
    {
        // Reject wgt_* widget key, rk_* on /v1/invoices, live/test mismatch, /v1/time* signing, traversal, matrix ;
        $invalidSignCalls = [
            ['wgt_public_123', 'sk_test_secret', 'GET', '/v1/invoices'],
            ['rk_test_payout1', 'sk_test_secret', 'POST', '/v1/invoices'],
            ['rk_live_payout1', 'sk_live_secret', 'POST', '/v1/refunds'],
            ['pk_live_abc123', 'sk_test_secret', 'POST', '/v1/invoices'],
            ['pk_test_abc123', 'sk_live_secret', 'POST', '/v1/invoices'],
            ['pk_test_abc123', 'sk_test_secret', 'GET', '/v1/time'],
            ['pk_test_abc123', 'sk_test_secret', 'GET', '/v1/%74ime'],
            ['pk_test_abc123', 'sk_test_secret', 'GET', '/v1/%2574ime'],
            ['pk_test_abc123', 'sk_test_secret', 'GET', '/v1/invoices/../balances'],
            ['pk_test_abc123', 'sk_test_secret', 'GET', '/v1/invoices;matrix=1'],
            ['pk_test_abc123', 'sk_test_secret', 'GET', '/v1/invoices%3Bmatrix=1'],
            ['pk_test_abc123', 'sk_test_secret', 'GET', '/v1/invoices%253Bmatrix=1'],
            ['pk_live_abc123', 'sk_live_secret', 'POST', '/v1/sandbox/invoices/inv_1/simulate-payment'],
            ['pk_test_abc123', 'sk_test_secret', 'GET', '/v1/balances'],
        ];

        foreach ($invalidSignCalls as [$key, $secret, $method, $path]) {
            $threw = false;
            try {
                Signer::signRequest($key, $secret, 1700000000, $method, $path);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected Signer to reject {$key} on {$method} {$path}");
        }

        // Valid Hosted Checkout URLs including optional ?returnUrl=...
        self::assertTrue(Client::isValidPaymentUrl('https://checkout.paymos.io/invoice/inv_abc123', 'inv_abc123'));
        self::assertTrue(Client::isValidPaymentUrl('https://pay.paymos.io/i/inv_abc123', 'inv_abc123'));
        self::assertTrue(Client::isValidPaymentUrl(
            'https://checkout.paymos.io/invoice/inv_abc123?returnUrl=https%3A%2F%2Fbilling.example%2Fdone',
            'inv_abc123'
        ));
        self::assertTrue(Client::isValidPaymentUrl(
            'https://pay.paymos.io/i/inv_abc123?returnUrl=https%3A%2F%2Fbilling.example%2Fdone&lang=tr',
            'inv_abc123'
        ));

        // Untrusted / malformed Hosted Checkout URLs MUST be rejected
        $badUrls = [
            ['https://evil.example/invoice/inv_abc123', 'inv_abc123'],
            ['http://checkout.paymos.io/invoice/inv_abc123', 'inv_abc123'],
            ['https://checkout.paymos.io:443/invoice/inv_abc123', 'inv_abc123'],
            ['https://user@checkout.paymos.io/invoice/inv_abc123', 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_abc123#frag', 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_other', 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_abc123?returnUrl=javascript%3Aalert(1)', 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_1?cancel_url=javascript%3Aalert(1)', 'inv_1'],
            ['https://checkout.paymos.io/invoice/inv_1?returnUrl=https%3A%2F%2Fuser%3Apass%40shop.example%2Fok', 'inv_1'],
            ['https://checkout.paymos.io/invoice/inv_1?cancel_url=https%3A%2F%2Fuser%3Apass%40shop.example%2Fcancel', 'inv_1'],
            ['https://checkout.paymos.io/invoice/inv_1?redirect_url=javascript%3Aalert(1)', 'inv_1'],
            ['https://checkout.paymos.io/invoice/inv_1?success_url=https%3A%2F%2Fshop.example%2Fok%23frag', 'inv_1'],
            ['https://checkout.paymos.io/invoice/inv_abc123?returnUrl=data%3Atext%2Fhtml%2Ctest', 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_abc123?returnUrl=https%3A%2F%2F', 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_abc123?foo="><script>', 'inv_abc123'],
            ["https://checkout.paymos.io/invoice/inv_abc123?foo='bar'", 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_abc123?foo=`bar`', 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_abc123?foo=%3Cscript%3E', 'inv_abc123'],
            ['https://checkout.paymos.io/invoice/inv_abc123?k=sk_live_leak123', 'inv_abc123'],
            ['https://pay.paymos.io/invoice/inv_abc123', 'inv_abc123'],
        ];
        foreach ($badUrls as [$url, $expectedId]) {
            self::assertFalse(Client::isValidPaymentUrl($url, $expectedId), "Expected rejection for {$url}");
        }

        // Redactor key classification sanity & masked placeholder rejection (R-1)
        $meta = Redactor::classifyApiKey('pk_live_sample99');
        self::assertSame('payment', $meta['role']);
        self::assertSame('live', $meta['environment']);
        self::assertSame('pk_live_****', $meta['masked_key']);

        foreach (['pk_live_****', 'pk_test_****', 'pk_live_abc*123', 'rk_live_****'] as $maskedOrStarKey) {
            $threw = false;
            try {
                Redactor::classifyApiKey($maskedOrStarKey);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected classifyApiKey to reject masked/wildcard key {$maskedOrStarKey}");
        }
    }
}

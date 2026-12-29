<?php

/**
 * Security, Encryption, Connect, EventStore, and Webhook Matrix Tests for WISECP v5 Paymos Module.
 *
 * @package Paymos\Wisecp\Tests
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp\Tests;

use Paymos\Http\HttpResponse;
use Paymos\Http\MockTransport;
use Paymos\Wisecp\Internal\Config as PaymosConfig;
use Paymos\Wisecp\Internal\ConnectHandler;
use Paymos\Wisecp\Internal\CredentialStore;
use Paymos\Wisecp\Internal\InMemoryDbDriver;
use Paymos\Wisecp\Internal\PdoDbDriver;
use Paymos\Wisecp\Internal\PdoEventStore;
use Paymos\Wisecp\Internal\SnapshotStore;
use PHPUnit\Framework\TestCase;

final class SecurityAndWebhookTest extends TestCase
{
    private const SANDBOX_SECRET = 'whsec_sandbox_wisecp_secret_001';
    private const LIVE_SECRET = 'whsec_live_wisecp_secret_002';
    private const TEST_KEY = 'wisecp-master-crypt-key-32-bytes-minimum';
    private const FIXED_NOW = 1767000000;

    protected function setUp(): void
    {
        \Transactions::reset();
        \Config::reset();
        \Admin::reset();
        \UserManager::reset();
        \FileManager::reset();
    }

    public function testZeroCustomProtocolFilesAndVersionMarkerParity(): void
    {
        $pluginRoot = dirname(__DIR__);
        $srcDir = $pluginRoot . '/coremio/modules/Payment/Paymos/src';

        foreach ([
            'Constants.php',
            'PaymosException.php',
            'Redactor.php',
            'Signer.php',
            'Client.php',
            'ProblemDetails.php',
            'WebhookVerifier.php',
            'StateStoreInterface.php',
            'FileStateStore.php',
            'WebhookProcessor.php',
        ] as $forbidden) {
            self::assertFalse(is_file($srcDir . '/' . $forbidden), "Legacy custom protocol file must not exist: {$forbidden}");
        }

        self::assertFalse(is_file($pluginRoot . '/tests/fixtures/contract.json'));
        self::assertFalse(is_file($pluginRoot . '/tests/ConformanceVectorsTest.php'));
        self::assertFalse(is_file($pluginRoot . '/scripts/build-zip.php'));

        $configFile = require $pluginRoot . '/coremio/modules/Payment/Paymos/config.php';
        self::assertIsArray($configFile);
        $configVersion = (string) ($configFile['meta']['version'] ?? '');
        self::assertMatchesRegularExpression('/^\d+\.\d+\.\d+$/', PaymosConfig::PLUGIN_VERSION);
        self::assertSame(PaymosConfig::PLUGIN_VERSION, $configVersion);

        $composer = json_decode((string) file_get_contents($pluginRoot . '/composer.json'), true);
        self::assertIsArray($composer);
        self::assertArrayNotHasKey('version', $composer);
        self::assertSame('^1.14', $composer['require']['paymos/php-sdk'] ?? null);
        self::assertArrayNotHasKey('build:zip', $composer['scripts'] ?? []);
    }

    public function testConfigRedactsSecretsAndMasksDebugInfo(): void
    {
        $config = PaymosConfig::fromSettings(['mode' => 'sandbox'], $this->sampleCredentials());
        $leaked = 'Auth HMAC-SHA256 pk_test_abc:deadbeef secret=sk_test_wisecp_secret_123 wh=whsec_sandbox_wisecp_secret_001';
        $sanitized = $config->sanitizeMessage($leaked);

        self::assertStringNotContainsString('sk_test_wisecp_secret_123', $sanitized);
        self::assertStringNotContainsString('whsec_sandbox_wisecp_secret_001', $sanitized);
        self::assertStringContainsString('[REDACTED]', $sanitized);

        $debug = $config->__debugInfo();
        self::assertSame('[REDACTED]', $debug['environments']['sandbox']['api_secret']);
        self::assertSame('[REDACTED]', $debug['environments']['sandbox']['webhook_secret']);
        self::assertSame('[REDACTED]', $debug['environments']['live']['api_secret']);
        self::assertSame('[REDACTED]', $debug['environments']['live']['webhook_secret']);
    }

    public function testCredentialStoreUsesAesGcmEnvelopeAndWisecpCryptKey(): void
    {
        $db = new InMemoryDbDriver();
        \Config::set('crypt/system', self::TEST_KEY);

        $store = new CredentialStore($db, null, static fn (): int => self::FIXED_NOW);
        $store->saveCredentials($this->sampleCredentials());

        $raw = $store->getSetting('credentials_v1');
        self::assertIsString($raw);
        self::assertStringContainsString('"algorithm":"A256GCM"', $raw);
        self::assertStringNotContainsString('sk_test_wisecp_secret_123', $raw);
        self::assertStringNotContainsString(self::SANDBOX_SECRET, $raw);

        $loaded = $store->loadCredentials();
        self::assertSame('prj_wisecp_sandbox', $loaded['sandbox']['project_id']);
        self::assertSame('prj_wisecp_live', $loaded['live']['project_id']);

        $refundCfg = $store->refundConfig('sandbox');
        self::assertTrue($refundCfg['refunds_enabled']);
        self::assertSame(1, $refundCfg['refund_contract_version']);
        self::assertSame(['invoice_refunds_v1'], $refundCfg['capabilities']);

        // Key rotation fallback re-seals under the new key transparently.
        $rotatedStore = new CredentialStore(
            $db,
            static fn (): string => 'new-rotated-wisecp-key-2026',
            static fn (): int => self::FIXED_NOW,
            static fn (): array => [self::TEST_KEY]
        );
        $rotatedLoaded = $rotatedStore->loadCredentials();
        self::assertSame('prj_wisecp_live', $rotatedLoaded['live']['project_id']);

        // Fail closed when encryption key is absent.
        \Config::reset();
        $noKeyStore = new CredentialStore($db, null, static fn (): int => self::FIXED_NOW);
        $this->expectException(\RuntimeException::class);
        $noKeyStore->loadCredentials();
    }

    public function testConnectHandlerStartPollAndStrictGuards(): void
    {
        $db = new InMemoryDbDriver();
        $store = new CredentialStore($db, static fn (): string => self::TEST_KEY, static fn (): int => self::FIXED_NOW);

        $transport = new MockTransport([
            new HttpResponse(200, (string) json_encode([
                'device_code' => 'dev_code_wisecp_1',
                'user_code' => 'ABCD-1234',
                'verification_uri_complete' => 'https://app.paymos.io/connect/cms/verify?user_code=ABCD-1234',
                'expires_in' => 600,
                'interval' => 5,
            ]), []),
            new HttpResponse(400, (string) json_encode(['error' => 'authorization_pending']), []),
            new HttpResponse(200, (string) json_encode([
                'paymos_config' => [
                    'plugin' => 'wisecp',
                    'source_url' => 'https://panel.wisecp-host.example',
                    'environments' => $this->sampleCredentials(),
                ],
            ]), []),
        ]);

        $handler = new ConnectHandler(
            $store,
            $transport,
            static function (): void {
            }
        );

        $started = $handler->start('https://panel.wisecp-host.example/', 'https://panel.wisecp-host.example/admin/gateways');
        self::assertSame('ABCD-1234', $started['user_code']);
        self::assertStringContainsString('cms=wisecp', $started['verification_url']);
        self::assertStringContainsString('source_url=https%3A%2F%2Fpanel.wisecp-host.example', $started['verification_url']);

        $pending = $handler->poll('https://panel.wisecp-host.example');
        self::assertSame('authorization_pending', $pending['status']);

        $connected = $handler->poll('https://panel.wisecp-host.example');
        self::assertSame('connected', $connected['status']);

        $saved = $store->loadCredentials();
        self::assertSame('prj_wisecp_sandbox', $saved['sandbox']['project_id']);
        self::assertSame('prj_wisecp_live', $saved['live']['project_id']);
        self::assertSame([], $store->loadState());
    }

    public function testConnectHandlerRejectsHttpAndPluginMismatch(): void
    {
        $db = new InMemoryDbDriver();
        $store = new CredentialStore($db, static fn (): string => self::TEST_KEY, static fn (): int => self::FIXED_NOW);

        $handler = new ConnectHandler($store, new MockTransport([]), static function (): void {
        });

        try {
            $handler->start('http://insecure.example');
            self::fail('Expected HTTP source_url to be rejected.');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('HTTPS', $e->getMessage());
        }

        try {
            $handler->start('https://panel.example/?foo=bar');
            self::fail('Expected query string in source_url to be rejected.');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('clean HTTPS origin', $e->getMessage());
        }

        // Plugin mismatch during poll clears state and throws.
        $transport = new MockTransport([
            new HttpResponse(200, (string) json_encode([
                'device_code' => 'dev_code_bad_plugin',
                'user_code' => 'WXYZ-9999',
                'verification_uri_complete' => 'https://app.paymos.io/connect/cms/verify?user_code=WXYZ-9999',
                'expires_in' => 600,
                'interval' => 5,
            ]), []),
            new HttpResponse(200, (string) json_encode([
                'paymos_config' => [
                    'plugin' => 'whmcs',
                    'source_url' => 'https://panel.example',
                    'environments' => $this->sampleCredentials(),
                ],
            ]), []),
        ]);
        $mismatchHandler = new ConnectHandler($store, $transport, static function (): void {
        });
        $mismatchHandler->start('https://panel.example');

        try {
            $mismatchHandler->poll('https://panel.example');
            self::fail('Expected plugin mismatch to throw.');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('does not match', $e->getMessage());
            self::assertSame([], $store->loadState());
            self::assertSame([], $store->loadCredentials());
        }
    }

    public function testPdoEventStoreOwnerFencingAndCasTakeover(): void
    {
        $now = self::FIXED_NOW;
        $clock = static function () use (&$now): int {
            return $now;
        };
        $db = new InMemoryDbDriver();
        $workerA = new PdoEventStore($db, $clock);
        $workerB = new PdoEventStore($db, $clock);

        self::assertTrue($workerA->remember('evt_1', 3600));
        self::assertFalse($workerB->remember('evt_1', 3600));
        self::assertFalse($workerB->isCommitted('evt_1'));

        // Wrong owner cannot release or commit worker A's reservation.
        $workerB->release('evt_1');
        self::assertFalse($workerB->commit('evt_1'));
        self::assertFalse($workerB->remember('evt_1', 3600));

        // After reservation TTL expires, worker B takes over via CAS; worker A loses ownership.
        $now += PdoEventStore::RESERVATION_SECONDS + 1;
        self::assertTrue($workerB->remember('evt_1', 3600));
        self::assertFalse($workerA->commit('evt_1'));
        self::assertTrue($workerB->commit('evt_1'));
        self::assertTrue($workerA->isCommitted('evt_1'));
    }

    public function testWebhookValidSettlementDuplicateInFlightAndBadSignature(): void
    {
        $db = new InMemoryDbDriver();
        $orderId = '501';
        $externalId = 'wisecp_501_0';
        $invoiceId = 'inv_wisecp_501';
        $txHash = '0xabc123confirmedtxhash';

        $apiInvoice = $this->invoicePayload($invoiceId, $externalId, '49.90', 'USD', 'paid', true, $txHash);
        $gateway = $this->makeConnectedGateway($db, 'sandbox', new MockTransport([
            new HttpResponse(200, (string) json_encode($apiInvoice), []),
        ]));
        $this->seedSnapshot($gateway, $orderId, $externalId, $invoiceId, '49.90', 'USD', 'sandbox');
        \Transactions::put($orderId, [
            'amount' => '49.90',
            'currency' => 'USD',
            'status' => 'pending',
            'is_paid' => false,
        ]);

        $rawBody = (string) json_encode([
            'event_id' => 'evt_paid_501',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => $apiInvoice,
        ]);

        // 1. Non-POST returns 405
        $getRes = $gateway->callback_process([
            'method' => 'GET',
            'headers' => [],
            'raw_body' => '',
            'emit_http' => false,
        ]);
        self::assertSame(405, $getRes['status']);

        // 2. Bad signature returns 401
        $badSigRes = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => 't=' . self::FIXED_NOW . ',v1=' . str_repeat('0', 64)],
            'raw_body' => $rawBody,
            'emit_http' => false,
        ]);
        self::assertSame(401, $badSigRes['status']);

        // 3. Stale timestamp returns 401
        $staleSig = $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW - 600, $rawBody);
        $staleRes = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $staleSig],
            'raw_body' => $rawBody,
            'emit_http' => false,
        ]);
        self::assertSame(401, $staleRes['status']);

        // 4. Dual-v1 rotation with valid signature settles 1x with confirmed tx_hash
        $dualSig = 't=' . self::FIXED_NOW . ',v1=' . str_repeat('a', 64) . ',v1=' . hash_hmac('sha256', self::FIXED_NOW . '.' . $rawBody, self::SANDBOX_SECRET);
        $okRes = $gateway->callback([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $dualSig],
            'raw_body' => $rawBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $okRes['status']);
        self::assertFalse($okRes['duplicate']);
        self::assertTrue($okRes['data']['applied']);
        self::assertSame($txHash, $okRes['data']['transaction_id']);
        self::assertCount(1, \Transactions::$successfulCalls);
        self::assertSame($txHash, \Transactions::$successfulCalls[0]['data']['transaction_id']);

        // 5. Committed duplicate returns 200 without second settlement
        $dupRes = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $dualSig],
            'raw_body' => $rawBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $dupRes['status']);
        self::assertTrue($dupRes['duplicate']);
        self::assertCount(1, \Transactions::$successfulCalls);

        // 6. Active in-flight reservation returns 409
        $inFlightBody = (string) json_encode([
            'event_id' => 'evt_inflight_501',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => $apiInvoice,
        ]);
        $eventStore = new PdoEventStore($db, static fn (): int => self::FIXED_NOW);
        self::assertTrue($eventStore->remember('evt_inflight_501', 3600));
        $inFlightSig = $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $inFlightBody);
        $inFlightRes = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $inFlightSig],
            'raw_body' => $inFlightBody,
            'emit_http' => false,
        ]);
        self::assertSame(409, $inFlightRes['status']);
        self::assertSame('event_in_progress', $inFlightRes['data']['error']);
    }

    public function testWebhookCrossEnvironmentSandboxToLiveBlockedWithManualReview(): void
    {
        $db = new InMemoryDbDriver();
        $orderId = '502';
        $externalId = 'wisecp_502_0';
        $invoiceId = 'inv_wisecp_502_sbx';

        // Active mode is LIVE, incoming webhook is signed with SANDBOX secret.
        $gateway = $this->makeConnectedGateway($db, 'live', new MockTransport([]));
        $this->seedSnapshot($gateway, $orderId, $externalId, $invoiceId, '100.00', 'USD', 'sandbox');
        \Transactions::put($orderId, [
            'amount' => '100.00',
            'currency' => 'USD',
            'status' => 'pending',
            'is_paid' => false,
        ]);

        $rawBody = (string) json_encode([
            'event_id' => 'evt_cross_env_1',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => $this->invoicePayload($invoiceId, $externalId, '100.00', 'USD', 'paid', true, '0xsbx'),
        ]);
        $sig = $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $rawBody);

        $res = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $sig],
            'raw_body' => $rawBody,
            'emit_http' => false,
        ]);

        self::assertSame(200, $res['status']);
        self::assertSame('environment_mismatch', $res['data']['status']);
        self::assertTrue($res['data']['manual_review']);
        self::assertFalse($res['data']['applied']);
        self::assertCount(0, \Transactions::$successfulCalls);
        self::assertCount(1, \Transactions::$notes);
        self::assertStringContainsString('sandbox', \Transactions::$notes[0]['note']);
        self::assertStringContainsString('live', \Transactions::$notes[0]['note']);

        // Second cross-env event is idempotent on the manual-review note.
        $rawBody2 = (string) json_encode([
            'event_id' => 'evt_cross_env_2',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => $this->invoicePayload($invoiceId, $externalId, '100.00', 'USD', 'paid', true, '0xsbx'),
        ]);
        $res2 = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $rawBody2)],
            'raw_body' => $rawBody2,
            'emit_http' => false,
        ]);
        self::assertSame(200, $res2['status']);
        self::assertCount(0, \Transactions::$successfulCalls);
        self::assertCount(1, \Transactions::$notes);
    }

    public function testWebhookIsTestMismatchAmountMismatchPaidLateAndUpstreamErrors(): void
    {
        $db = new InMemoryDbDriver();
        $orderId = '503';
        $externalId = 'wisecp_503_0';
        $invoiceId = 'inv_wisecp_503';

        $apiInvoicePaid = $this->invoicePayload($invoiceId, $externalId, '25.00', 'USD', 'paid', true, '0xtx503');
        $apiInvoiceLate = array_merge(
            $this->invoicePayload($invoiceId, $externalId, '25.00', 'USD', 'expired', true, '0xtx503late'),
            ['paid_late_at' => '2026-12-29T10:00:00Z']
        );

        $gateway = $this->makeConnectedGateway($db, 'sandbox', new MockTransport([
            new HttpResponse(200, (string) json_encode($apiInvoicePaid), []), // for amount mismatch
            new HttpResponse(503, (string) json_encode(['error' => 'unavailable']), []), // transient 503
            new HttpResponse(404, (string) json_encode(['error' => 'not_found']), []), // upstream 4xx -> 502
            new HttpResponse(200, (string) json_encode($apiInvoiceLate), []), // paid_late #1
            new HttpResponse(200, (string) json_encode($apiInvoiceLate), []), // paid_late #2
        ]));
        $this->seedSnapshot($gateway, $orderId, $externalId, $invoiceId, '25.00', 'USD', 'sandbox');

        // 1. is_test=false signed with sandbox secret -> 400
        $badIsTestBody = (string) json_encode([
            'event_id' => 'evt_istest_503',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => $this->invoicePayload($invoiceId, $externalId, '25.00', 'USD', 'paid', false, '0xtx'),
        ]);
        $resIsTest = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $badIsTestBody)],
            'raw_body' => $badIsTestBody,
            'emit_http' => false,
        ]);
        self::assertSame(400, $resIsTest['status']);
        self::assertSame('environment_mismatch', $resIsTest['data']['reason']);

        // 2. AmountGuard mismatch (WISECP billing invoice changed to 99.00) -> 400 + manual review note
        \Transactions::put($orderId, [
            'amount' => '99.00',
            'currency' => 'USD',
            'status' => 'pending',
            'is_paid' => false,
        ]);
        $mismatchBody = (string) json_encode([
            'event_id' => 'evt_amount_503',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => $apiInvoicePaid,
        ]);
        $resMismatch = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $mismatchBody)],
            'raw_body' => $mismatchBody,
            'emit_http' => false,
        ]);
        self::assertSame(400, $resMismatch['status']);
        self::assertSame('amount_or_currency_mismatch', $resMismatch['data']['reason']);
        self::assertCount(0, \Transactions::$successfulCalls);
        self::assertCount(1, \Transactions::$notes);

        // 3. Upstream 503 during reverse-verify -> HTTP 503 (transient)
        $res503 = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $mismatchBody)],
            'raw_body' => $mismatchBody,
            'emit_http' => false,
        ]);
        self::assertSame(503, $res503['status']);

        // 4. Upstream 404 during reverse-verify -> HTTP 502
        $res502 = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $mismatchBody)],
            'raw_body' => $mismatchBody,
            'emit_http' => false,
        ]);
        self::assertSame(502, $res502['status']);

        // 5. invoice.paid_late -> 200 note-only, idempotent across repeated events
        \Transactions::reset();
        \Transactions::put($orderId, [
            'amount' => '25.00',
            'currency' => 'USD',
            'status' => 'pending',
            'is_paid' => false,
        ]);
        $lateBody1 = (string) json_encode([
            'event_id' => 'evt_late_503_1',
            'event_type' => 'invoice.paid_late',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => $apiInvoiceLate,
        ]);
        $resLate1 = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $lateBody1)],
            'raw_body' => $lateBody1,
            'emit_http' => false,
        ]);
        self::assertSame(200, $resLate1['status']);
        self::assertTrue($resLate1['data']['paid_late_noted']);
        self::assertTrue($resLate1['data']['applied']);
        self::assertCount(0, \Transactions::$successfulCalls);
        self::assertCount(1, \Transactions::$notes);

        $lateBody2 = (string) json_encode([
            'event_id' => 'evt_late_503_2',
            'event_type' => 'invoice.paid_late',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => $apiInvoiceLate,
        ]);
        $resLate2 = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $this->signWebhook(self::SANDBOX_SECRET, self::FIXED_NOW, $lateBody2)],
            'raw_body' => $lateBody2,
            'emit_http' => false,
        ]);
        self::assertSame(200, $resLate2['status']);
        self::assertFalse($resLate2['data']['applied']);
        self::assertCount(1, \Transactions::$notes);
    }

    public function testPdoDbDriverSqliteSchemaTransactionsAndReadOnlyTablesExist(): void
    {
        if (!in_array('sqlite', \PDO::getAvailableDrivers(), true)) {
            self::assertTrue(true);
            return;
        }

        $pdo = new \PDO('sqlite::memory:');
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $driver = new PdoDbDriver($pdo);

        self::assertFalse($driver->tablesExist());
        $driver->ensureSchema();
        self::assertTrue($driver->tablesExist());

        // Nested savepoint transaction inside active transaction rolls back inner work cleanly.
        $driver->beginTransaction();
        $driver->upsert(CredentialStore::TABLE, [
            'setting_key' => 'outer',
            'setting_value' => '1',
            'updated_at' => self::FIXED_NOW,
        ], 'setting_key');
        $driver->beginTransaction();
        $driver->upsert(CredentialStore::TABLE, [
            'setting_key' => 'inner',
            'setting_value' => '2',
            'updated_at' => self::FIXED_NOW,
        ], 'setting_key');
        $driver->rollBack();
        $driver->commit();

        self::assertNotNull($driver->selectOne(CredentialStore::TABLE, ['setting_key' => 'outer']));
        self::assertNull($driver->selectOne(CredentialStore::TABLE, ['setting_key' => 'inner']));
    }

    private function makeConnectedGateway(InMemoryDbDriver $db, string $mode, MockTransport $transport): \Paymos
    {
        $gateway = new \Paymos($db, $transport, static fn (): int => self::FIXED_NOW);
        $gateway->setKeyProvider(static fn (): string => self::TEST_KEY);
        $gateway->setConfig([
            'meta' => ['name' => 'Paymos', 'version' => PaymosConfig::PLUGIN_VERSION, 'logo' => 'logo.svg'],
            'status' => true,
            'settings' => ['mode' => $mode],
        ]);
        $gateway->getCredentialStore()->saveCredentials($this->sampleCredentials());

        return $gateway;
    }

    private function seedSnapshot(
        \Paymos $gateway,
        string $orderId,
        string $externalOrderId,
        string $paymosInvoiceId,
        string $amount,
        string $currency,
        string $environment
    ): void {
        $projectId = $environment === 'sandbox' ? 'prj_wisecp_sandbox' : 'prj_wisecp_live';
        $gateway->getSnapshotStore()->save([
            'external_order_id' => $externalOrderId,
            'paymos_invoice_id' => $paymosInvoiceId,
            'platform_ref' => $orderId,
            'amount' => $amount,
            'currency' => $currency,
            'environment' => $environment,
            'project_id' => $projectId,
            'payment_url' => 'https://pay.paymos.io/inv/' . $paymosInvoiceId,
            'status' => 'awaiting_payment',
            'renewal_attempt' => 0,
            'created_at' => self::FIXED_NOW - 120,
            'updated_at' => self::FIXED_NOW - 120,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function invoicePayload(
        string $invoiceId,
        string $externalOrderId,
        string $amount,
        string $currency,
        string $status,
        bool $isTest,
        string $txHash
    ): array {
        return [
            'invoice_id' => $invoiceId,
            'project_id' => $isTest ? 'prj_wisecp_sandbox' : 'prj_wisecp_live',
            'status' => $status,
            'is_test' => $isTest,
            'order' => [
                'external_id' => $externalOrderId,
                'amount' => $amount,
                'currency' => $currency,
            ],
            'payment' => [
                'currency' => 'USDT',
                'network' => 'TRON',
                'transfers' => [
                    [
                        'status' => 'confirmed',
                        'tx_hash' => $txHash,
                    ],
                ],
            ],
        ];
    }

    private function signWebhook(string $secret, int $timestamp, string $rawBody): string
    {
        return 't=' . $timestamp . ',v1=' . hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private function sampleCredentials(): array
    {
        return [
            'sandbox' => [
                'base_url' => 'https://api.paymos.io',
                'api_key' => 'pk_test_wisecp_key_123',
                'api_secret' => 'sk_test_wisecp_secret_123',
                'project_id' => 'prj_wisecp_sandbox',
                'webhook_secret' => self::SANDBOX_SECRET,
                'capabilities' => ['invoice_refunds_v1'],
                'refund_contract_version' => 1,
                'refunds_enabled' => true,
            ],
            'live' => [
                'base_url' => 'https://api.paymos.io',
                'api_key' => 'pk_live_wisecp_key_456',
                'api_secret' => 'sk_live_wisecp_secret_456',
                'project_id' => 'prj_wisecp_live',
                'webhook_secret' => self::LIVE_SECRET,
                'capabilities' => ['invoice_refunds_v1'],
                'refund_contract_version' => 1,
                'refunds_enabled' => true,
            ],
        ];
    }
}

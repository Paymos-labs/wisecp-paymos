<?php

/**
 * WISECP Adapter, Checkout, Reconciler, Async-Safe Refund, Contract 2b, and 6-Locale Tests.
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
use Paymos\Plugin\RefundStates;
use Paymos\Wisecp\Internal\CheckoutService;
use Paymos\Wisecp\Internal\Config as PaymosConfig;
use Paymos\Wisecp\Internal\InMemoryDbDriver;
use Paymos\Wisecp\Internal\RefundAdapter;
use Paymos\Wisecp\Internal\RefundIntentStore;
use Paymos\Wisecp\Internal\SnapshotStore;
use Paymos\Wisecp\Internal\Translation;
use PHPUnit\Framework\TestCase;

final class WisecpAdapterTest extends TestCase
{
    private const SANDBOX_SECRET = 'whsec_sandbox_wisecp_adapter_001';
    private const LIVE_SECRET = 'whsec_live_wisecp_adapter_002';
    private const TEST_KEY = 'wisecp-adapter-crypt-key-32-bytes';
    private const FIXED_NOW = 1767100000;

    protected function setUp(): void
    {
        \Transactions::reset();
        \Config::reset();
        \Admin::reset();
        \UserManager::reset();
        \FileManager::reset();
    }

    public function testConfigFieldsHaveZeroManualSecretFieldsAndCanonicalWebhookPath(): void
    {
        $db = new InMemoryDbDriver();
        $gateway = new \Paymos($db, new MockTransport([]), static fn (): int => self::FIXED_NOW);
        $gateway->setKeyProvider(static fn (): string => self::TEST_KEY);

        self::assertSame('/payment/Paymos/callback_process', $gateway->get_webhook_url());

        $fields = $gateway->config_fields();
        self::assertSame(['paymos_connect', 'mode'], array_keys($fields));

        foreach ([
            'project_id',
            'api_key',
            'api_secret',
            'webhook_secret',
            'live_api_key',
            'live_api_secret',
            'live_webhook_secret',
            'live_prev_webhook_secret',
            'test_api_key',
            'test_api_secret',
            'test_webhook_secret',
            'test_prev_webhook_secret',
        ] as $forbiddenField) {
            self::assertArrayNotHasKey($forbiddenField, $fields, "Manual secret field must not exist: {$forbiddenField}");
        }

        self::assertSame('sandbox', $fields['mode']['value']);
        self::assertFalse($fields['paymos_connect']['connected']);
        self::assertStringContainsString('/payment/Paymos/callback_process', $fields['paymos_connect']['content']);
    }

    public function testSettingsControllerEnforcesAdminCsrfAndStripsLegacySecrets(): void
    {
        $db = new InMemoryDbDriver();
        $gateway = new \Paymos($db, new MockTransport([]), static fn (): int => self::FIXED_NOW);
        $gateway->setKeyProvider(static fn (): string => self::TEST_KEY);

        $existing = [
            'meta' => ['name' => 'Paymos', 'version' => PaymosConfig::PLUGIN_VERSION, 'logo' => 'logo.svg'],
            'status' => true,
            'settings' => [
                'mode' => 'sandbox',
                'live_api_secret' => 'sk_live_legacy_leak',
                'test_webhook_secret' => 'whsec_legacy_leak',
            ],
        ];

        // 1. Unauthenticated caller -> 403
        $unauth = \paymos_wisecp_save_settings(['mode' => 'live'], $existing, [], $gateway);
        self::assertSame('error', $unauth['status']);
        self::assertSame(403, $unauth['http_status']);

        $prevSession = $_SESSION ?? null;
        try {
            // 2. Authenticated admin without valid CSRF -> 419
            \UserManager::$adminLoggedIn = true;
            $_SESSION = ['csrf_token' => 'tok_expected'];
            $noCsrf = \paymos_wisecp_save_settings([
                'mode' => 'live',
                'csrf_token' => 'tok_wrong',
            ], $existing, [], $gateway);
            self::assertSame('error', $noCsrf['status']);
            self::assertSame(419, $noCsrf['http_status']);

            // 2b. Spoofed request-supplied session_csrf_token MUST NOT bypass session CSRF check (R1)
            $spoofedCsrf = \paymos_wisecp_save_settings([
                'mode' => 'live',
                'session_csrf_token' => 'attacker_tok',
                'csrf_token' => 'attacker_tok',
            ], $existing, [], $gateway);
            self::assertSame('error', $spoofedCsrf['status']);
            self::assertSame(419, $spoofedCsrf['http_status']);

            // 2c. Missing session CSRF token fails closed even if request sends session_csrf_token
            $_SESSION = [];
            $noSessionCsrf = \paymos_wisecp_save_settings([
                'mode' => 'live',
                'session_csrf_token' => 'attacker_tok',
                'csrf_token' => 'attacker_tok',
            ], $existing, [], $gateway);
            self::assertSame('error', $noSessionCsrf['status']);
            self::assertSame(419, $noSessionCsrf['http_status']);

            // 3. Valid admin + session CSRF saves ONLY mode and strips legacy secret fields
            $_SESSION = ['csrf_token' => 'tok_valid'];
            $ok = \paymos_wisecp_save_settings([
                'mode' => 'live',
                'live_api_secret' => 'sk_live_should_never_be_saved',
                'csrf_token' => 'tok_valid',
            ], $existing, [], $gateway);
            self::assertSame('successful', $ok['status']);
            self::assertSame(200, $ok['http_status']);
            self::assertSame('live', $ok['config']['settings']['mode']);
            self::assertArrayNotHasKey('live_api_secret', $ok['config']['settings']);
            self::assertArrayNotHasKey('test_webhook_secret', $ok['config']['settings']);

            // 4. Invalid mode rejected with 400
            $badMode = \paymos_wisecp_save_settings([
                'mode' => 'staging',
                'csrf_token' => 'tok_valid',
            ], $existing, [], $gateway);
            self::assertSame('error', $badMode['status']);
            self::assertSame(400, $badMode['http_status']);
        } finally {
            if ($prevSession === null) {
                unset($_SESSION);
            } else {
                $_SESSION = $prevSession;
            }
        }
    }

    public function testCheckoutStatusCreatingRecoveryProductsAndInvoiceReplacement(): void
    {
        $db = new InMemoryDbDriver();
        $transport = new MockTransport([
            // 1. Recovery replay of persisted STATUS_CREATING intent -> POST /v1/invoices
            new HttpResponse(201, (string) json_encode([
                'invoice_id' => 'inv_recovered_701',
                'payment_url' => 'https://pay.paymos.io/inv/inv_recovered_701',
                'status' => 'awaiting_payment',
                'expires_at' => self::FIXED_NOW + 1800,
            ]), []),
            // 2. keepsExistingInvoice() live check -> GET /v1/invoices/inv_recovered_701
            new HttpResponse(200, (string) json_encode([
                'invoice_id' => 'inv_recovered_701',
                'status' => 'awaiting_payment',
                'expires_at' => self::FIXED_NOW + 1800,
            ]), []),
            // 3. Subsequent checkout with changed amount triggers InvoiceReplacement::close() -> POST cancel
            new HttpResponse(200, (string) json_encode([
                'invoice_id' => 'inv_recovered_701',
                'status' => 'cancelled',
            ]), []),
            // 4. New replacement invoice creation (wisecp_701_1)
            new HttpResponse(201, (string) json_encode([
                'invoice_id' => 'inv_replaced_701',
                'payment_url' => 'https://pay.paymos.io/inv/inv_replaced_701',
                'status' => 'awaiting_payment',
                'expires_at' => self::FIXED_NOW + 3600,
            ]), []),
        ]);

        $gateway = $this->makeConnectedGateway($db, 'sandbox', $transport);

        // Simulate a crash that left a STATUS_CREATING intent with captured products[] & client_id.
        $capturedProducts = [
            ['title' => 'Cloud VPS NVMe', 'quantity' => 1, 'unit_amount' => '19.99'],
        ];
        $gateway->getSnapshotStore()->save([
            'external_order_id' => 'wisecp_701_0',
            'paymos_invoice_id' => 'pending:wisecp_701_0',
            'platform_ref' => '701',
            'client_id' => 'wisecp-client-42',
            'payload_meta' => (string) json_encode([
                'products_captured' => true,
                'products' => $capturedProducts,
                'client_id_captured' => true,
                'client_id' => 'wisecp-client-42',
            ]),
            'amount' => '19.99',
            'currency' => 'USD',
            'environment' => 'sandbox',
            'project_id' => 'prj_wisecp_sandbox',
            'payment_url' => '',
            'status' => SnapshotStore::STATUS_CREATING,
            'renewal_attempt' => 0,
        ]);

        // Recovering checkout replays exact persisted intent even if caller passes different products/amount.
        $html1 = $gateway->payment_area([
            'checkout_id' => '701',
            'amount' => '19.99',
            'cid' => 1, // Money::Currency(1) => USD
            'user_id' => 42,
            'products' => [
                ['title' => 'Cloud VPS NVMe', 'quantity' => 1, 'unit_amount' => '19.99'],
                ['title' => 'Coupon', 'type' => 'discount', 'quantity' => 1, 'unit_amount' => '5.00'],
            ],
        ]);
        self::assertStringContainsString('https://pay.paymos.io/inv/inv_recovered_701', $html1);

        $reqs = $transport->requests();
        $firstBody = json_decode($reqs[0]['body'], true);
        self::assertSame('wisecp_701_0', $firstBody['external_order_id']);
        self::assertSame('19.99', $firstBody['amount']);
        self::assertSame('wisecp-client-42', $firstBody['client_id']);
        self::assertSame($capturedProducts, $firstBody['products']);

        // Now checkout with updated amount 29.99 closes old invoice via InvoiceReplacement and mints wisecp_701_1.
        $html2 = $gateway->payment_area([
            'checkout_id' => '701',
            'amount' => '29.99',
            'currency' => 'USD',
            'user_id' => 42,
            'products' => [
                ['title' => 'Cloud VPS Pro', 'quantity' => 1, 'unit_amount' => '29.99'],
            ],
        ]);
        self::assertStringContainsString('https://pay.paymos.io/inv/inv_replaced_701', $html2);

        $reqsAfter = $transport->requests();
        self::assertCount(4, $reqsAfter);
        self::assertStringContainsString('/v1/invoices/inv_recovered_701', $reqsAfter[1]['url']);
        self::assertStringContainsString('/v1/invoices/inv_recovered_701/cancel', $reqsAfter[2]['url']);
        $replacementBody = json_decode($reqsAfter[3]['body'], true);
        self::assertSame('wisecp_701_1', $replacementBody['external_order_id']);
        self::assertSame('29.99', $replacementBody['amount']);
        self::assertSame('Cloud VPS Pro', $replacementBody['products'][0]['title']);
    }

    public function testReconcilerRespectsThrottleEnvironmentAndAppliesPaidInvoice(): void
    {
        $now = self::FIXED_NOW;
        $clock = static function () use (&$now): int {
            return $now;
        };

        $db = new InMemoryDbDriver();
        $paidInvoice = $this->invoicePayload('inv_rec_801', 'wisecp_801_0', '75.00', 'USD', 'paid', true, '0xreconciled801');
        $transport = new MockTransport([
            new HttpResponse(200, (string) json_encode($paidInvoice), []),
            new HttpResponse(200, (string) json_encode(['items' => [], 'next_cursor' => null]), []), // RefundDiscovery sandbox
            new HttpResponse(200, (string) json_encode(['items' => [], 'next_cursor' => null]), []), // RefundDiscovery live
            new HttpResponse(200, (string) json_encode(['items' => [], 'next_cursor' => null]), []), // 2nd throttled run: discovery sandbox
            new HttpResponse(200, (string) json_encode(['items' => [], 'next_cursor' => null]), []), // 2nd throttled run: discovery live
        ]);

        $gateway = new \Paymos($db, $transport, $clock);
        $gateway->setKeyProvider(static fn (): string => self::TEST_KEY);
        $gateway->setConfig([
            'meta' => ['name' => 'Paymos', 'version' => PaymosConfig::PLUGIN_VERSION, 'logo' => 'logo.svg'],
            'status' => true,
            'settings' => ['mode' => 'sandbox'],
        ]);
        $gateway->getCredentialStore()->saveCredentials($this->sampleCredentials());

        // Seed one active-env (sandbox) unpaid invoice and one opposite-env (live) unpaid invoice.
        $gateway->getSnapshotStore()->save([
            'external_order_id' => 'wisecp_801_0',
            'paymos_invoice_id' => 'inv_rec_801',
            'platform_ref' => '801',
            'amount' => '75.00',
            'currency' => 'USD',
            'environment' => 'sandbox',
            'project_id' => 'prj_wisecp_sandbox',
            'payment_url' => 'https://pay.paymos.io/inv/inv_rec_801',
            'status' => 'awaiting_payment',
            'created_at' => $now - 600,
            'updated_at' => $now - 600,
        ]);
        $gateway->getSnapshotStore()->save([
            'external_order_id' => 'wisecp_802_0',
            'paymos_invoice_id' => 'inv_rec_802_live',
            'platform_ref' => '802',
            'amount' => '75.00',
            'currency' => 'USD',
            'environment' => 'live',
            'project_id' => 'prj_wisecp_live',
            'payment_url' => 'https://pay.paymos.io/inv/inv_rec_802_live',
            'status' => 'awaiting_payment',
            'created_at' => $now - 300,
            'updated_at' => $now - 300,
        ]);
        \Transactions::put('801', ['amount' => '75.00', 'currency' => 'USD', 'status' => 'pending', 'is_paid' => false]);
        \Transactions::put('802', ['amount' => '75.00', 'currency' => 'USD', 'status' => 'pending', 'is_paid' => false]);

        $res1 = $gateway->runScheduledReconciliation(false);
        self::assertSame(1, $res1['invoices']);
        self::assertCount(1, \Transactions::$successfulCalls);
        self::assertSame('801', \Transactions::$successfulCalls[0]['order_id']);

        // Immediate second call within 600s throttle window sweeps 0 invoices.
        $now += 100;
        $res2 = $gateway->runScheduledReconciliation(false);
        self::assertSame(0, $res2['invoices']);
    }

    public function testRefundFullAsyncSafeRejectsUnmanagedFieldsAndProjectsOnceOnCompleted(): void
    {
        $db = new InMemoryDbDriver();
        $orderId = '901';
        $externalId = 'wisecp_901_0';
        $invoiceId = 'inv_ref_901';
        $withdrawalId = 'wd_ref_901';
        $txId = '0xpaid901';

        $invoiceWithSummary = array_merge(
            $this->invoicePayload($invoiceId, $externalId, '50.00', 'USD', 'paid', true, $txId),
            [
                'refund_summary' => [
                    'can_refund_full' => true,
                    'can_refund_overpayment' => false,
                    'full_refund_amount' => '50.00',
                    'overpayment_refund_amount' => null,
                ],
            ]
        );

        $refundProcessing = static function (string $refundExtId) use ($withdrawalId, $invoiceId): array {
            return [
                'withdrawal_id' => $withdrawalId,
                'invoice_id' => $invoiceId,
                'project_id' => 'prj_wisecp_sandbox',
                'is_test' => true,
                'mode' => 'full',
                'external_order_id' => $refundExtId,
                'status' => 'signed',
                'amount' => '50.000000',
                'currency' => 'USDT',
                'network' => 'TRON',
                'first_sender' => 'TFirstSenderAddress901',
                'destination_address' => 'TFirstSenderAddress901',
            ];
        };

        $refundCompleted = static function (string $refundExtId) use ($refundProcessing): array {
            $row = $refundProcessing($refundExtId);
            $row['status'] = 'completed';
            return $row;
        };

        $capturedRefundExtId = '';
        $stage = 'processing';
        $transport = new class($invoiceWithSummary, $refundProcessing, $refundCompleted, $capturedRefundExtId, $stage) implements \Paymos\Http\TransportInterface {
            /** @var array<string, mixed> */
            private array $invoice;
            /** @var callable */
            private $proc;
            /** @var callable */
            private $comp;
            private string $refundExtId;
            private string $stage;

            public function __construct(array $invoice, callable $proc, callable $comp, string &$refundExtId, string &$stage)
            {
                $this->invoice = $invoice;
                $this->proc = $proc;
                $this->comp = $comp;
                $this->refundExtId = &$refundExtId;
                $this->stage = &$stage;
            }

            public function request($method, $url, array $headers, $body, $timeoutSeconds)
            {
                if ($method === 'GET' && str_contains($url, '/v1/invoices/')) {
                    return new HttpResponse(200, (string) json_encode($this->invoice), []);
                }
                if ($method === 'POST' && str_contains($url, '/v1/refunds')) {
                    $decoded = json_decode((string) $body, true);
                    $this->refundExtId = (string) ($decoded['external_order_id'] ?? '');
                    return new HttpResponse(201, (string) json_encode(($this->proc)($this->refundExtId)), []);
                }
                if ($method === 'GET' && str_contains($url, '/v1/refunds/')) {
                    $payload = $this->stage === 'completed'
                        ? ($this->comp)($this->refundExtId)
                        : ($this->proc)($this->refundExtId);
                    return new HttpResponse(200, (string) json_encode($payload), []);
                }
                throw new \RuntimeException('Unexpected request: ' . $method . ' ' . $url);
            }
        };

        $gateway = $this->makeConnectedGateway($db, 'sandbox', $transport);
        $gateway->setAdminAuthorizer(static fn (): bool => true);
        $gateway->setCsrfVerifier(static fn (): bool => true);

        $gateway->getSnapshotStore()->save([
            'external_order_id' => $externalId,
            'paymos_invoice_id' => $invoiceId,
            'platform_ref' => $orderId,
            'amount' => '50.00',
            'currency' => 'USD',
            'environment' => 'sandbox',
            'project_id' => 'prj_wisecp_sandbox',
            'payment_url' => 'https://pay.paymos.io/inv/' . $invoiceId,
            'transaction_id' => $txId,
            'status' => 'paid',
        ]);
        \Transactions::put($orderId, [
            'amount' => '50.00',
            'currency' => 'USD',
            'status' => 'paid',
            'is_paid' => true,
            'transaction_id' => $txId,
            'transaction_ids' => [$txId],
        ]);

        // 1. Unmanaged fields MUST be rejected before any API call.
        foreach (['address', 'destination_address', 'network', 'parts', 'crypto_amount', 'recipient', 'wallet'] as $forbidden) {
            $rejected = $gateway->refund([
                'invoice_id' => $orderId,
                'mode' => 'full',
                $forbidden => 'attacker-value',
            ]);
            self::assertSame('error', $rejected['status']);
            self::assertSame('refund_managed_input_only', $rejected['reason']);
        }

        // 2. Async-safe refund() while processing MUST return pending and MUST NOT debit WISECP locally.
        $pending = $gateway->refund([
            'invoice_id' => $orderId,
            'mode' => 'full',
            'amount' => '50.00',
            'request_token' => '11111111-1111-4111-8111-111111111111',
        ]);
        self::assertSame('pending', $pending['status']);
        self::assertFalse($pending['completed']);
        self::assertSame($withdrawalId, $pending['withdrawal_id']);
        self::assertCount(0, \Transactions::$refundedCalls);
        self::assertSame('paid', \Transactions::find($orderId)['status']);

        // 3. When Paymos transitions to completed and sends signed withdrawal.completed webhook,
        // CallbackProcessor routes to RefundAdapter::callback(), fetches fresh GETs, and projects once.
        $stage = 'completed';
        $webhookBody = (string) json_encode([
            'event_id' => 'evt_wd_completed_901',
            'event_type' => 'withdrawal.completed',
            'version' => 1,
            'occurred_at' => self::FIXED_NOW,
            'data' => [
                'type' => 'refund',
                'withdrawal_id' => $withdrawalId,
                'invoice_id' => $invoiceId,
                'project_id' => 'prj_wisecp_sandbox',
                'is_test' => true,
                'mode' => 'full',
                'external_order_id' => $capturedRefundExtId,
                'status' => 'completed',
            ],
        ]);
        $sig = 't=' . self::FIXED_NOW . ',v1=' . hash_hmac('sha256', self::FIXED_NOW . '.' . $webhookBody, self::SANDBOX_SECRET);
        $cbRes = $gateway->callback_process([
            'method' => 'POST',
            'headers' => ['X-Webhook-Signature' => $sig],
            'raw_body' => $webhookBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $cbRes['status']);
        self::assertCount(1, \Transactions::$refundedCalls);
        self::assertSame('refunded', \Transactions::find($orderId)['status']);

        // 4. Subsequent refundCheck() is idempotent — never debits a second time.
        $checkRes = $gateway->refundCheck(['operation_id' => $pending['operation_id']]);
        self::assertSame(200, $checkRes['status']);
        self::assertCount(1, \Transactions::$refundedCalls);

        // 5. Panel renders localized labels and RefundCopy strings.
        $panelRes = $gateway->refundPanel($orderId);
        self::assertSame(200, $panelRes['status']);
        self::assertArrayHasKey('refund_copy', $panelRes['body']);
        self::assertArrayHasKey('full_completed', $panelRes['body']['refund_copy']);
        self::assertCount(1, $panelRes['body']['intents']);
        self::assertSame('completed', $panelRes['body']['intents'][0]['cash_state']);
        self::assertSame('applied', $panelRes['body']['intents'][0]['projection_state']);
    }

    public function testRefundOverpaymentNotesOnlyAndKeepsInvoicePaid(): void
    {
        $db = new InMemoryDbDriver();
        $orderId = '902';
        $externalId = 'wisecp_902_0';
        $invoiceId = 'inv_over_902';
        $withdrawalId = 'wd_over_902';
        $txId = '0xpaidover902';

        $invoicePayload = array_merge(
            $this->invoicePayload($invoiceId, $externalId, '40.00', 'USD', 'paid_over', true, $txId),
            [
                'refund_summary' => [
                    'can_refund_full' => true,
                    'can_refund_overpayment' => true,
                    'full_refund_amount' => '40.00',
                    'overpayment_refund_amount' => '5.50',
                ],
            ]
        );

        $refundExtId = '';
        $transport = new class($invoicePayload, $withdrawalId, $invoiceId, $refundExtId) implements \Paymos\Http\TransportInterface {
            /** @var array<string, mixed> */
            private array $invoice;
            private string $wdId;
            private string $invId;
            private string $refundExtId;

            public function __construct(array $invoice, string $wdId, string $invId, string &$refundExtId)
            {
                $this->invoice = $invoice;
                $this->wdId = $wdId;
                $this->invId = $invId;
                $this->refundExtId = &$refundExtId;
            }

            public function request($method, $url, array $headers, $body, $timeoutSeconds)
            {
                if ($method === 'GET' && str_contains($url, '/v1/invoices/')) {
                    return new HttpResponse(200, (string) json_encode($this->invoice), []);
                }
                if ($method === 'POST' && str_contains($url, '/v1/refunds')) {
                    $decoded = json_decode((string) $body, true);
                    $this->refundExtId = (string) ($decoded['external_order_id'] ?? '');
                    return new HttpResponse(201, (string) json_encode($this->completedRefund()), []);
                }
                if ($method === 'GET' && str_contains($url, '/v1/refunds/')) {
                    return new HttpResponse(200, (string) json_encode($this->completedRefund()), []);
                }
                throw new \RuntimeException('Unexpected request: ' . $method . ' ' . $url);
            }

            /** @return array<string, mixed> */
            private function completedRefund(): array
            {
                return [
                    'withdrawal_id' => $this->wdId,
                    'invoice_id' => $this->invId,
                    'project_id' => 'prj_wisecp_sandbox',
                    'is_test' => true,
                    'mode' => 'overpayment',
                    'external_order_id' => $this->refundExtId,
                    'status' => 'completed',
                    'amount' => '5.500000',
                    'currency' => 'USDT',
                    'network' => 'TRON',
                    'first_sender' => 'TFirstSenderOver902',
                    'destination_address' => 'TFirstSenderOver902',
                ];
            }
        };

        $gateway = $this->makeConnectedGateway($db, 'sandbox', $transport);
        $gateway->setAdminAuthorizer(static fn (): bool => true);
        $gateway->setCsrfVerifier(static fn (): bool => true);

        $gateway->getSnapshotStore()->save([
            'external_order_id' => $externalId,
            'paymos_invoice_id' => $invoiceId,
            'platform_ref' => $orderId,
            'amount' => '40.00',
            'currency' => 'USD',
            'environment' => 'sandbox',
            'project_id' => 'prj_wisecp_sandbox',
            'payment_url' => 'https://pay.paymos.io/inv/' . $invoiceId,
            'transaction_id' => $txId,
            'status' => 'paid_over',
        ]);
        \Transactions::put($orderId, [
            'amount' => '40.00',
            'currency' => 'USD',
            'status' => 'paid',
            'is_paid' => true,
            'transaction_id' => $txId,
            'transaction_ids' => [$txId],
        ]);

        $res = $gateway->refund([
            'invoice_id' => $orderId,
            'mode' => 'overpayment',
            'request_token' => '22222222-2222-4222-8222-222222222222',
        ]);
        self::assertSame('successful', $res['status']);
        self::assertTrue($res['completed']);
        self::assertCount(0, \Transactions::$refundedCalls);
        self::assertSame('paid', \Transactions::find($orderId)['status']);
        self::assertCount(1, \Transactions::$notes);
        self::assertStringContainsString('overpayment', \Transactions::$notes[0]['note']);
    }

    public function testExternalRefundDiscoveryAndFourContract2bCrossEnvIsolationConditions(): void
    {
        // Condition 1: Active gateway is LIVE, external completed full refund is SANDBOX -> BLOCKED.
        $this->assertContract2bConditionBlocked('cond1_active_env_mismatch', 'live', 'sandbox', false, null);

        // Condition 2: Scoped native lookup returns mismatched binding -> BLOCKED.
        $this->assertContract2bConditionBlocked('cond2_scoped_lookup_mismatch', 'sandbox', 'sandbox', false, static function (string $cmd, array $input): array {
            if ($cmd === 'snapshot') {
                return [
                    'invoice' => ['id' => '910', 'status' => 'paid', 'amount' => '30.00', 'currency' => 'USD'],
                    'mapping' => [
                        'platform_ref' => '910',
                        'paymos_invoice_id' => 'inv_different_other',
                        'environment' => 'sandbox',
                        'external_order_id' => 'wisecp_910_0',
                        'amount' => '30.00',
                        'currency' => 'USD',
                        'transaction_id' => '0xtx910',
                        'status' => 'paid',
                    ],
                    'transaction' => ['invoice_id' => '910', 'transaction_id' => '0xtx910', 'amount' => '30.00', 'currency' => 'USD'],
                ];
            }
            return ['ok' => true];
        });

        // Condition 3: Opposite-env paid snapshot exists on same WISECP order -> BLOCKED.
        $this->assertContract2bConditionBlocked('cond3_opposite_paid_snapshot', 'sandbox', 'sandbox', true, null);

        // Condition 4: Native transaction parity fails (wrong tx_id) -> BLOCKED.
        $this->assertContract2bConditionBlocked('cond4_native_tx_mismatch', 'sandbox', 'sandbox', false, static function (string $cmd, array $input): array {
            if ($cmd === 'snapshot') {
                return [
                    'invoice' => ['id' => '910', 'status' => 'paid', 'amount' => '30.00', 'currency' => 'USD'],
                    'mapping' => [
                        'platform_ref' => '910',
                        'paymos_invoice_id' => 'inv_ext_910',
                        'environment' => 'sandbox',
                        'external_order_id' => 'wisecp_910_0',
                        'amount' => '30.00',
                        'currency' => 'USD',
                        'transaction_id' => '0xtx910',
                        'status' => 'paid',
                    ],
                    'transaction' => ['invoice_id' => '910', 'transaction_id' => '0xWRONG_TX_ID', 'amount' => '30.00', 'currency' => 'USD'],
                ];
            }
            return ['ok' => true];
        });

        // Happy path: all 4 conditions hold -> RefundDiscovery discovers & projects external full refund 1x.
        \Transactions::reset();
        $db = new InMemoryDbDriver();
        $transport = new MockTransport([
            // RefundDiscovery::page() -> GET /v1/refunds?limit=50
            new HttpResponse(200, (string) json_encode([
                'items' => [
                    [
                        'withdrawal_id' => 'wd_ext_happy_911',
                        'invoice_id' => 'inv_ext_911',
                        'project_id' => 'prj_wisecp_sandbox',
                        'is_test' => true,
                        'mode' => 'full',
                        'external_order_id' => 'dashboard_ref_911',
                    ],
                ],
                'next_cursor' => null,
            ]), []),
            // observeExternal() -> GET /v1/refunds/wd_ext_happy_911
            new HttpResponse(200, (string) json_encode([
                'withdrawal_id' => 'wd_ext_happy_911',
                'invoice_id' => 'inv_ext_911',
                'project_id' => 'prj_wisecp_sandbox',
                'is_test' => true,
                'mode' => 'full',
                'external_order_id' => 'dashboard_ref_911',
                'status' => 'completed',
                'amount' => '30.000000',
                'currency' => 'USDT',
                'network' => 'TRON',
                'first_sender' => 'TSender911',
                'destination_address' => 'TSender911',
            ]), []),
            // observeExternal() -> GET /v1/invoices/inv_ext_911
            new HttpResponse(200, (string) json_encode(
                $this->invoicePayload('inv_ext_911', 'wisecp_911_0', '30.00', 'USD', 'paid', true, '0xtx911')
            ), []),
        ]);

        $gateway = $this->makeConnectedGateway($db, 'sandbox', $transport);
        $gateway->getSnapshotStore()->save([
            'external_order_id' => 'wisecp_911_0',
            'paymos_invoice_id' => 'inv_ext_911',
            'platform_ref' => '911',
            'amount' => '30.00',
            'currency' => 'USD',
            'environment' => 'sandbox',
            'project_id' => 'prj_wisecp_sandbox',
            'payment_url' => 'https://pay.paymos.io/inv/inv_ext_911',
            'transaction_id' => '0xtx911',
            'status' => 'paid',
        ]);
        \Transactions::put('911', [
            'amount' => '30.00',
            'currency' => 'USD',
            'status' => 'paid',
            'is_paid' => true,
            'transaction_id' => '0xtx911',
            'transaction_ids' => ['0xtx911'],
        ]);

        $cfg = PaymosConfig::forWebhook(['mode' => 'sandbox'], $gateway->getCredentialStore()->loadCredentials());
        $adapter = new RefundAdapter(
            $cfg,
            $gateway->getCredentialStore(),
            $gateway->getSnapshotStore(),
            $gateway->getRefundIntentStore(),
            static fn (string $env, PaymosConfig $c): \Paymos\Client => new \Paymos\Client($c->clientConfig($env), $transport),
            null,
            static function (): void {
            },
            static fn (): int => self::FIXED_NOW
        );

        $checked = $adapter->discoverExternal('sandbox');
        self::assertSame(1, $checked);
        self::assertCount(1, \Transactions::$refundedCalls);
        self::assertSame('refunded', \Transactions::find('911')['status']);
    }

    public function testAllSixLocalesParityTranslationsAndAliases(): void
    {
        $supported = Translation::supportedLocales();
        self::assertSame(['en', 'ru', 'de', 'es', 'tr', 'zh-Hans'], $supported);

        $enRaw = Translation::rawCatalog('en');
        self::assertArrayHasKey('meta', $enRaw);
        self::assertArrayHasKey('name', $enRaw['meta']);
        self::assertArrayNotHasKey('name', $enRaw, 'Top-level "name" must not duplicate meta.name');

        $enFlat = Translation::catalog('en');
        $enKeys = array_keys($enFlat);
        sort($enKeys);

        foreach ($supported as $locale) {
            $raw = Translation::rawCatalog($locale);
            self::assertArrayHasKey('meta', $raw, "Locale {$locale} missing meta");
            self::assertArrayHasKey('name', $raw['meta'], "Locale {$locale} missing meta.name");
            self::assertArrayNotHasKey('name', $raw, "Locale {$locale} has duplicate top-level name");

            $flat = Translation::catalog($locale);
            $keys = array_keys($flat);
            sort($keys);
            self::assertSame($enKeys, $keys, "Locale {$locale} keys must match en.php exactly");

            if ($locale !== 'en') {
                $sameCount = 0;
                foreach ($enFlat as $k => $v) {
                    self::assertNotSame('', trim($flat[$k]), "Locale {$locale}:{$k} must not be blank");
                    if ($flat[$k] === $v) {
                        $sameCount++;
                    }
                }
                self::assertLessThan(count($enFlat), $sameCount, "Locale {$locale} must be genuinely translated");
            }
        }

        // Alias resolution across BCP-47, POSIX, and full names.
        self::assertSame('ru', Translation::resolveLocale('ru_RU'));
        self::assertSame('de', Translation::resolveLocale('de-AT'));
        self::assertSame('es', Translation::resolveLocale('es-MX'));
        self::assertSame('tr', Translation::resolveLocale('turkish'));
        self::assertSame('zh-Hans', Translation::resolveLocale('zh-CN'));
        self::assertSame('zh-Hans', Translation::resolveLocale('zh_Hans_CN'));
        self::assertSame('en', Translation::resolveLocale('fr-FR'));
    }

    private function assertContract2bConditionBlocked(
        string $label,
        string $activeMode,
        string $refundEnv,
        bool $addOppositeEnvPaidSnapshot,
        ?callable $customNative
    ): void {
        \Transactions::reset();
        $db = new InMemoryDbDriver();
        $isTest = $refundEnv === 'sandbox';
        $projectId = $isTest ? 'prj_wisecp_sandbox' : 'prj_wisecp_live';

        $transport = new MockTransport([
            new HttpResponse(200, (string) json_encode([
                'withdrawal_id' => 'wd_' . $label,
                'invoice_id' => 'inv_ext_910',
                'project_id' => $projectId,
                'is_test' => $isTest,
                'mode' => 'full',
                'external_order_id' => 'ext_' . $label,
                'status' => 'completed',
                'amount' => '30.000000',
                'currency' => 'USDT',
                'network' => 'TRON',
                'first_sender' => 'TSender910',
                'destination_address' => 'TSender910',
            ]), []),
            new HttpResponse(200, (string) json_encode(
                $this->invoicePayload('inv_ext_910', 'wisecp_910_0', '30.00', 'USD', 'paid', $isTest, '0xtx910')
            ), []),
        ]);

        $gateway = $this->makeConnectedGateway($db, $activeMode, $transport);
        $gateway->getSnapshotStore()->save([
            'external_order_id' => 'wisecp_910_0',
            'paymos_invoice_id' => 'inv_ext_910',
            'platform_ref' => '910',
            'amount' => '30.00',
            'currency' => 'USD',
            'environment' => $refundEnv,
            'project_id' => $projectId,
            'payment_url' => 'https://pay.paymos.io/inv/inv_ext_910',
            'transaction_id' => '0xtx910',
            'status' => 'paid',
        ]);
        if ($addOppositeEnvPaidSnapshot) {
            $oppEnv = $refundEnv === 'sandbox' ? 'live' : 'sandbox';
            $gateway->getSnapshotStore()->save([
                'external_order_id' => 'wisecp_910_opp',
                'paymos_invoice_id' => 'inv_ext_910_opp',
                'platform_ref' => '910',
                'amount' => '30.00',
                'currency' => 'USD',
                'environment' => $oppEnv,
                'project_id' => $oppEnv === 'sandbox' ? 'prj_wisecp_sandbox' : 'prj_wisecp_live',
                'payment_url' => 'https://pay.paymos.io/inv/inv_ext_910_opp',
                'transaction_id' => '0xtx910_opp',
                'status' => 'paid',
            ]);
        }

        \Transactions::put('910', [
            'amount' => '30.00',
            'currency' => 'USD',
            'status' => 'paid',
            'is_paid' => true,
            'transaction_id' => '0xtx910',
            'transaction_ids' => ['0xtx910'],
        ]);

        $cfg = PaymosConfig::forWebhook(['mode' => $activeMode], $gateway->getCredentialStore()->loadCredentials());
        $adapter = new RefundAdapter(
            $cfg,
            $gateway->getCredentialStore(),
            $gateway->getSnapshotStore(),
            $gateway->getRefundIntentStore(),
            static fn (string $env, PaymosConfig $c): \Paymos\Client => new \Paymos\Client($c->clientConfig($env), $transport),
            $customNative,
            static function (): void {
            },
            static fn (): int => self::FIXED_NOW
        );

        $adapter->observeExternal([
            'withdrawal_id' => 'wd_' . $label,
            'invoice_id' => 'inv_ext_910',
            'project_id' => $projectId,
            'is_test' => $isTest,
            'mode' => 'full',
            'external_order_id' => 'ext_' . $label,
        ], $refundEnv);

        self::assertCount(0, \Transactions::$refundedCalls, "Contract 2b {$label} must block native refund projection");
        self::assertSame('paid', \Transactions::find('910')['status'], "Contract 2b {$label} must keep order paid");
    }

    private function makeConnectedGateway(InMemoryDbDriver $db, string $mode, \Paymos\Http\TransportInterface $transport): \Paymos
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

    /**
     * @return array<string, array<string, mixed>>
     */
    private function sampleCredentials(): array
    {
        return [
            'sandbox' => [
                'base_url' => 'https://api.paymos.io',
                'api_key' => 'pk_test_wisecp_adapter_123',
                'api_secret' => 'sk_test_wisecp_adapter_123',
                'project_id' => 'prj_wisecp_sandbox',
                'webhook_secret' => self::SANDBOX_SECRET,
                'capabilities' => ['invoice_refunds_v1'],
                'refund_contract_version' => 1,
                'refunds_enabled' => true,
            ],
            'live' => [
                'base_url' => 'https://api.paymos.io',
                'api_key' => 'pk_live_wisecp_adapter_456',
                'api_secret' => 'sk_live_wisecp_adapter_456',
                'project_id' => 'prj_wisecp_live',
                'webhook_secret' => self::LIVE_SECRET,
                'capabilities' => ['invoice_refunds_v1'],
                'refund_contract_version' => 1,
                'refunds_enabled' => true,
            ],
        ];
    }
}

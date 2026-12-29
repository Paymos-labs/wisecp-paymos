<?php

/**
 * WISECP v5 Native Adapter End-to-End & Deterministic ZIP Builder Tests.
 *
 * Covers:
 * - config_fields() write-only secret handling & en/tr localizations
 * - controllers/settings.php validation, write-only preservation, and secret redaction
 * - payment_area() checkout creation (including ?returnUrl=), exact minor units, snapshot persistence
 * - callback_process() reverse-verified settlement once, duplicate no-op, terminal rollback block,
 *   invoice.paid_late note-only without GET, cross-env manual review, and refund webhook note
 * - refund() POST /v1/refunds (full & overpayment) and forbidden-field rejection
 * - scripts/build-zip.php deterministic archive (version-agnostic, --output=, no tests/vendor)
 *
 * @package Paymos\Wisecp\Tests
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp\Tests;

use Paymos;
use Paymos\Wisecp\Constants;
use Paymos\Wisecp\FileStateStore;
use Paymos\Wisecp\WebhookVerifier;
use PHPUnit\Framework\TestCase;
use Transactions;

final class WisecpAdapterTest extends TestCase
{
    private const NOW = 1700000000;
    private const LIVE_WEBHOOK_SECRET = 'whsec_wisecp_live_secret_001';
    private const TEST_WEBHOOK_SECRET = 'whsec_wisecp_test_secret_001';

    private string $tempDir = '';

    protected function setUp(): void
    {
        Transactions::reset();
        \FileManager::reset();
        $this->tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos-wisecp-adapter-' . bin2hex(random_bytes(6));
        mkdir($this->tempDir, 0700, true);
    }

    protected function tearDown(): void
    {
        $this->removeDirectory($this->tempDir);
    }

    public function testConfigFieldsWriteOnlyAndLocalizations(): void
    {
        $en = require dirname(__DIR__) . '/coremio/modules/Payment/Paymos/lang/en.php';
        $tr = require dirname(__DIR__) . '/coremio/modules/Payment/Paymos/lang/tr.php';
        self::assertIsArray($en);
        self::assertIsArray($tr);
        self::assertSame(array_keys($en), array_keys($tr));
        self::assertNotSame($en['pay-button'], $tr['pay-button']);

        $module = $this->makeConfiguredModule('live');
        $fields = $module->config_fields();

        // Raw secrets AND API keys MUST NEVER appear in config_fields values (write-only R-1 guard)
        foreach ([
            'live_api_key',
            'live_api_secret',
            'live_webhook_secret',
            'live_prev_webhook_secret',
            'test_api_key',
            'test_api_secret',
            'test_webhook_secret',
        ] as $writeOnlyField) {
            self::assertArrayHasKey($writeOnlyField, $fields);
            self::assertTrue($fields[$writeOnlyField]['write_only']);
            self::assertSame('', $fields[$writeOnlyField]['value']);
        }
        self::assertTrue($fields['live_api_key']['configured']);
        self::assertTrue($fields['live_api_secret']['configured']);
        self::assertTrue($fields['live_webhook_secret']['configured']);
        self::assertStringContainsString('pk_live_****', (string) $fields['live_api_key']['placeholder']);
        self::assertStringContainsString('pk_test_****', (string) $fields['test_api_key']['placeholder']);

        // Default state path must avoid a predictable /tmp/paymos-wisecp-state path (R-11)
        $freshModule = new Paymos();
        $defaultPath = $freshModule->defaultStateFilePath();
        self::assertStringNotContainsString('paymos-wisecp-state', $defaultPath);
        self::assertStringContainsString('storage', $defaultPath);
    }

    public function testSettingsControllerWriteOnlyPreservationAndValidation(): void
    {
        $existing = $this->makeConfiguredModule('live')->config;

        // Blank API key & secret submission MUST preserve existing live & sandbox keys (R-1)
        $saved = paymos_wisecp_save_settings([
            'environment'          => 'live',
            'project_id'           => 'prj_wisecp_1',
            'live_api_key'         => '',
            'live_api_secret'      => '',
            'live_webhook_secret'  => '',
            'test_api_key'         => '',
            'test_api_secret'      => '',
            'customer_fee_percent' => '15',
            'webhook_tolerance'    => '120',
        ], $existing);

        self::assertSame('successful', $saved['status']);
        self::assertSame('pk_live_wisecp_key', $saved['config']['settings']['live_api_key']);
        self::assertSame('pk_test_wisecp_key', $saved['config']['settings']['test_api_key']);
        self::assertSame('sk_live_wisecp_secret', $saved['config']['settings']['live_api_secret']);
        self::assertSame(self::LIVE_WEBHOOK_SECRET, $saved['config']['settings']['live_webhook_secret']);
        self::assertSame(15, $saved['config']['settings']['customer_fee_percent']);
        self::assertSame(120, $saved['config']['settings']['webhook_tolerance']);

        // Submitting masked placeholders (pk_live_**** / pk_test_****) MUST preserve real stored keys (R-1)
        $maskedSubmit = paymos_wisecp_save_settings([
            'environment'          => 'live',
            'project_id'           => 'prj_wisecp_1',
            'live_api_key'         => 'pk_live_****',
            'test_api_key'         => 'pk_test_****',
            'customer_fee_percent' => '20',
        ], $existing);
        self::assertSame('successful', $maskedSubmit['status']);
        self::assertSame('pk_live_wisecp_key', $maskedSubmit['config']['settings']['live_api_key']);
        self::assertSame('pk_test_wisecp_key', $maskedSubmit['config']['settings']['test_api_key']);
        self::assertSame(20, $maskedSubmit['config']['settings']['customer_fee_percent']);

        // Reject newly entered wildcard/masked key when no key is stored OR when a single * is entered (R-1)
        $emptyConfig = [
            'meta'     => ['name' => 'Paymos', 'version' => Constants::PLUGIN_VERSION],
            'status'   => true,
            'settings' => [],
        ];
        $newMaskedRejected = paymos_wisecp_save_settings([
            'environment'     => 'live',
            'project_id'      => 'prj_wisecp_1',
            'live_api_key'    => 'pk_live_****',
            'live_api_secret' => 'sk_live_fresh_secret',
        ], $emptyConfig);
        self::assertSame('error', $newMaskedRejected['status']);

        $wildcardRejected = paymos_wisecp_save_settings([
            'environment'     => 'live',
            'project_id'      => 'prj_wisecp_1',
            'live_api_key'    => 'pk_live_bad*key',
            'live_api_secret' => '',
        ], $existing);
        self::assertSame('error', $wildcardRejected['status']);
        self::assertSame('pk_live_wisecp_key', $wildcardRejected['config']['settings']['live_api_key']);

        // Reject payout key (rk_*), widget key (wgt_*), and env mismatch without leaking secrets
        $badKey = paymos_wisecp_save_settings([
            'environment'     => 'live',
            'project_id'      => 'prj_wisecp_1',
            'live_api_key'    => 'rk_live_payout_not_allowed',
            'live_api_secret' => 'sk_live_secret_never_echo',
        ], $existing);
        self::assertSame('error', $badKey['status']);
        self::assertStringNotContainsString('secret_never_echo', $badKey['message']);
        self::assertStringNotContainsString('payout_not_allowed', $badKey['message']);

        $wgtKey = paymos_wisecp_save_settings([
            'environment'     => 'sandbox',
            'project_id'      => 'prj_wisecp_1',
            'test_api_key'    => 'wgt_public_key_bad',
            'test_api_secret' => 'sk_test_secret_123',
        ], $existing);
        self::assertSame('error', $wgtKey['status']);

        $envMismatch = paymos_wisecp_save_settings([
            'environment'     => 'live',
            'project_id'      => 'prj_wisecp_1',
            'live_api_key'    => 'pk_live_wisecp_key',
            'live_api_secret' => 'sk_test_wrong_env',
        ], $existing);
        self::assertSame('error', $envMismatch['status']);

        // Explicit clear flag clears previous rotated webhook secret
        $withPrev = $existing;
        $withPrev['settings']['live_prev_webhook_secret'] = 'whsec_old_rotated_001';
        $cleared = paymos_wisecp_save_settings([
            'environment'                    => 'live',
            'project_id'                     => 'prj_wisecp_1',
            'clear_live_prev_webhook_secret' => '1',
        ], $withPrev);
        self::assertSame('successful', $cleared['status']);
        self::assertSame('', $cleared['config']['settings']['live_prev_webhook_secret']);
    }

    public function testCheckoutWebhookReverseVerifyPaidLateAndRefundEndToEnd(): void
    {
        $requests = [];
        $getCalls = 0;
        $nextInvoiceStatus = 'paid';

        $module = $this->makeConfiguredModule('live', function (string $method, string $url, array $headers, string $body) use (&$requests, &$getCalls, &$nextInvoiceStatus): array {
            $requests[] = [
                'method'  => $method,
                'url'     => $url,
                'headers' => $headers,
                'body'    => $body,
            ];

            if ($method === 'POST' && str_ends_with($url, '/v1/invoices')) {
                $payload = json_decode($body, true, 32, JSON_THROW_ON_ERROR);

                return [
                    'status' => 201,
                    'body'   => json_encode([
                        'invoice_id'  => 'inv_wisecp_501',
                        'project_id'  => $payload['project_id'],
                        'status'      => 'awaiting_client',
                        'is_test'     => false,
                        'payment_url' => 'https://checkout.paymos.io/invoice/inv_wisecp_501?returnUrl=https%3A%2F%2Fhosting.example%2Fthanks',
                        'order'       => [
                            'external_id' => $payload['external_order_id'],
                            'amount'      => $payload['amount'],
                            'currency'    => $payload['currency'],
                        ],
                    ], JSON_THROW_ON_ERROR),
                ];
            }

            if ($method === 'GET' && str_contains($url, '/v1/invoices/inv_wisecp_501')) {
                $getCalls++;

                return [
                    'status' => 200,
                    'body'   => json_encode([
                        'invoice_id'  => 'inv_wisecp_501',
                        'project_id'  => 'prj_wisecp_1',
                        'status'      => $nextInvoiceStatus,
                        'is_test'     => false,
                        'payment_url' => 'https://pay.paymos.io/i/inv_wisecp_501',
                        'order'       => [
                            'external_id' => 'wisecp-501',
                            'amount'      => '149.90',
                            'currency'    => 'TRY',
                        ],
                    ], JSON_THROW_ON_ERROR),
                ];
            }

            if ($method === 'POST' && str_ends_with($url, '/v1/refunds')) {
                $payload = json_decode($body, true, 32, JSON_THROW_ON_ERROR);

                return [
                    'status' => 201,
                    'body'   => json_encode([
                        'withdrawal_id' => 'wdr_refund_501',
                        'invoice_id'    => $payload['invoice_id'],
                        'mode'          => $payload['mode'],
                        'amount'        => '149.90',
                        'currency'      => 'USDT',
                        'network'       => 'TRC20',
                        'status'        => 'created',
                        'type'          => 'refund',
                        'project_id'    => 'prj_wisecp_1',
                    ], JSON_THROW_ON_ERROR),
                ];
            }

            return ['status' => 404, 'body' => '{}'];
        });

        // 1. Checkout via WISECP numeric currency ID 3 (TRY)
        $html = $module->payment_area([
            'checkout_id' => 501,
            'amount'      => '149.9',
            'cid'         => 3,
            'user_id'     => 77,
        ]);

        self::assertStringContainsString('https://checkout.paymos.io/invoice/inv_wisecp_501?returnUrl=https%3A%2F%2Fhosting.example%2Fthanks', $html);
        self::assertCount(1, $requests);
        self::assertSame('POST', $requests[0]['method']);
        self::assertStringStartsWith('HMAC-SHA256 pk_live_wisecp_key:', $requests[0]['headers']['Authorization']);

        $sentInvoiceBody = json_decode($requests[0]['body'], true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('149.90', $sentInvoiceBody['amount']);
        self::assertSame('TRY', $sentInvoiceBody['currency']);
        self::assertSame('wisecp-501', $sentInvoiceBody['external_order_id']);

        // 2. Signed invoice.paid webhook -> reverse-verifies GET -> credits Transactions::successful ONCE
        $paidBody = json_encode([
            'event_id'    => 'evt_paid_501',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_wisecp_501',
                'project_id' => 'prj_wisecp_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => [
                    'external_id' => 'wisecp-501',
                    'amount'      => '149.90',
                    'currency'    => 'TRY',
                ],
            ],
        ], JSON_THROW_ON_ERROR);
        $paidSig = WebhookVerifier::buildSignatureHeader(self::LIVE_WEBHOOK_SECRET, self::NOW, $paidBody);

        $paidRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json; charset=utf-8', 'X-Webhook-Signature' => $paidSig],
            'raw_body'  => $paidBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $paidRes['status']);
        self::assertSame('settled', $paidRes['action']);
        self::assertSame(1, $getCalls);
        self::assertCount(1, Transactions::$successfulCalls);
        self::assertSame('501', (string) Transactions::$successfulCalls[0]['order_id']);

        // 3. Duplicate event_id -> 200 no-op, NO second credit, NO second GET
        $dupRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $paidSig],
            'raw_body'  => $paidBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $dupRes['status']);
        self::assertSame('duplicate', $dupRes['action']);
        self::assertSame(1, $getCalls);
        self::assertCount(1, Transactions::$successfulCalls);

        // 4. Terminal rollback attempt (invoice.cancelled after paid) -> blocked, status stays paid
        $nextInvoiceStatus = 'cancelled';
        $cancelBody = json_encode([
            'event_id'    => 'evt_cancel_after_paid',
            'event_type'  => 'invoice.cancelled',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_wisecp_501',
                'project_id' => 'prj_wisecp_1',
                'status'     => 'cancelled',
                'is_test'    => false,
                'order'      => [
                    'external_id' => 'wisecp-501',
                    'amount'      => '149.90',
                    'currency'    => 'TRY',
                ],
            ],
        ], JSON_THROW_ON_ERROR);
        $cancelSig = WebhookVerifier::buildSignatureHeader(self::LIVE_WEBHOOK_SECRET, self::NOW, $cancelBody);
        $cancelRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $cancelSig],
            'raw_body'  => $cancelBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $cancelRes['status']);
        self::assertTrue($cancelRes['manual_review']);
        self::assertCount(0, Transactions::$failedCalls);
        $storedAfterRollback = $module->getStateStore()->findOrderAttempt('wisecp-501');
        self::assertSame('paid', $storedAfterRollback['status'] ?? null);

        // 5. invoice.paid_late -> note-only, ZERO reverse-verification GET calls, NO reopening
        $getCallsBeforeLate = $getCalls;
        $lateBody = json_encode([
            'event_id'    => 'evt_paid_late_501',
            'event_type'  => 'invoice.paid_late',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_wisecp_501',
                'project_id' => 'prj_wisecp_1',
                'is_test'    => false,
                'order'      => [
                    'external_id' => 'wisecp-501',
                    'amount'      => '149.90',
                    'currency'    => 'TRY',
                ],
            ],
        ], JSON_THROW_ON_ERROR);
        $lateSig = WebhookVerifier::buildSignatureHeader(self::LIVE_WEBHOOK_SECRET, self::NOW, $lateBody);
        $lateRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $lateSig],
            'raw_body'  => $lateBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $lateRes['status']);
        self::assertSame('paid_late_noted', $lateRes['action']);
        self::assertSame($getCallsBeforeLate, $getCalls, 'invoice.paid_late MUST NOT invoke GET /v1/invoices/{id}');
        self::assertCount(1, Transactions::$successfulCalls);
        self::assertGreaterThan(0, count(Transactions::$notes));

        // 6. Server-calculated refunds (full + overpayment) and forbidden field rejection
        $fullRefund = $module->refund([
            'invoice_id'               => 'inv_wisecp_501',
            'mode'                     => 'full',
            'refund_external_order_id' => 'wisecp-refund-501-full',
        ]);
        self::assertSame('successful', $fullRefund['status']);
        self::assertSame('wdr_refund_501', $fullRefund['withdrawal_id']);
        self::assertSame('full', $fullRefund['mode']);

        $overRefund = $module->refund([
            'invoice_id'               => 'inv_wisecp_501',
            'mode'                     => 'overpayment',
            'refund_external_order_id' => 'wisecp-refund-501-over',
        ]);
        self::assertSame('successful', $overRefund['status']);
        self::assertSame('overpayment', $overRefund['mode']);

        $forbiddenRefund = $module->refund([
            'invoice_id' => 'inv_wisecp_501',
            'mode'       => 'full',
            'amount'     => '10.00',
        ]);
        self::assertSame('error', $forbiddenRefund['status']);

        // 7. Refund webhook (withdrawal.completed with data.type === 'refund') adds note & returns 200
        $notesBeforeRefund = count(Transactions::$notes);
        $refundWhBody = json_encode([
            'event_id'    => 'evt_refund_done_501',
            'event_type'  => 'withdrawal.completed',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'withdrawal_id'     => 'wdr_refund_501',
                'invoice_id'        => 'inv_wisecp_501',
                'external_order_id' => 'wisecp-refund-501-full',
                'type'              => 'refund',
                'status'            => 'completed',
                'amount'            => '149.90',
                'currency'          => 'USDT',
                'is_test'           => false,
            ],
        ], JSON_THROW_ON_ERROR);
        $refundWhSig = WebhookVerifier::buildSignatureHeader(self::LIVE_WEBHOOK_SECRET, self::NOW, $refundWhBody);
        $refundWhRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json; charset=utf-8', 'X-Webhook-Signature' => $refundWhSig],
            'raw_body'  => $refundWhBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $refundWhRes['status']);
        self::assertSame('refund_noted', $refundWhRes['action']);
        self::assertGreaterThan($notesBeforeRefund, count(Transactions::$notes));
    }

    public function testCallbackProcessCrossEnvBlockedAndExpiredThenPaidLateDoesNotReopen(): void
    {
        $getCalls = 0;
        $module = $this->makeConfiguredModule('live', static function (string $method, string $url) use (&$getCalls): array {
            if ($method === 'GET' && str_contains($url, '/v1/invoices/inv_exp_801')) {
                $getCalls++;

                return [
                    'status' => 200,
                    'body'   => json_encode([
                        'invoice_id' => 'inv_exp_801',
                        'project_id' => 'prj_wisecp_1',
                        'status'     => 'expired',
                        'is_test'    => false,
                        'order'      => ['external_id' => 'wisecp-801', 'amount' => '40.00', 'currency' => 'USD'],
                    ], JSON_THROW_ON_ERROR),
                ];
            }

            return ['status' => 404, 'body' => '{}'];
        });

        $module->getStateStore()->saveOrderAttempt('wisecp-801', [
            'order_id'          => 801,
            'external_order_id' => 'wisecp-801',
            'invoice_id'        => 'inv_exp_801',
            'is_test'           => false,
            'project_id'        => 'prj_wisecp_1',
            'amount'            => '40.00',
            'currency'          => 'USD',
            'status'            => 'awaiting_client',
            'manual_review'     => false,
            'notes'             => [],
        ]);

        // Sandbox invoice.paid webhook on Live WISECP module -> blocked, 200 + manual_review, NO settlement
        $sandboxPaid = json_encode([
            'event_id'    => 'evt_xenv_801',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_exp_801',
                'project_id' => 'prj_wisecp_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'wisecp-801', 'amount' => '40.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $sandboxSig = WebhookVerifier::buildSignatureHeader(self::LIVE_WEBHOOK_SECRET, self::NOW, $sandboxPaid);
        $xenvRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json; charset=utf-8', 'X-Webhook-Signature' => $sandboxSig],
            'raw_body'  => $sandboxPaid,
            'emit_http' => false,
        ]);
        self::assertSame(200, $xenvRes['status']);
        self::assertTrue($xenvRes['manual_review']);
        self::assertCount(0, Transactions::$successfulCalls);
        self::assertSame(0, $getCalls);

        // Authoritative invoice.expired -> reverse-verified GET once, Transactions::failed called
        $expBody = json_encode([
            'event_id'    => 'evt_exp_801',
            'event_type'  => 'invoice.expired',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_exp_801',
                'project_id' => 'prj_wisecp_1',
                'status'     => 'expired',
                'is_test'    => false,
                'order'      => ['external_id' => 'wisecp-801', 'amount' => '40.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $expSig = WebhookVerifier::buildSignatureHeader(self::LIVE_WEBHOOK_SECRET, self::NOW, $expBody);
        $expRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $expSig],
            'raw_body'  => $expBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $expRes['status']);
        self::assertSame('failed', $expRes['action']);
        self::assertSame(1, $getCalls);
        self::assertCount(1, Transactions::$failedCalls);
        self::assertCount(0, Transactions::$successfulCalls);

        // Subsequent invoice.paid_late on expired order -> note only, NO GET, NO reopening
        $lateBody = json_encode([
            'event_id'    => 'evt_late_801',
            'event_type'  => 'invoice.paid_late',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_exp_801',
                'project_id' => 'prj_wisecp_1',
                'is_test'    => false,
                'order'      => ['external_id' => 'wisecp-801', 'amount' => '40.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $lateSig = WebhookVerifier::buildSignatureHeader(self::LIVE_WEBHOOK_SECRET, self::NOW, $lateBody);
        $lateRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $lateSig],
            'raw_body'  => $lateBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $lateRes['status']);
        self::assertSame('paid_late_noted', $lateRes['action']);
        self::assertSame(1, $getCalls, 'paid_late MUST NOT trigger GET /v1/invoices/{id}');
        self::assertCount(0, Transactions::$successfulCalls);
        self::assertSame('expired', $module->getStateStore()->findOrderAttempt('wisecp-801')['status'] ?? null);
    }

    public function testCheckoutFormattingForZeroThreeAndSixDecimalCurrencies(): void
    {
        $capturedAmounts = [];
        $module = $this->makeConfiguredModule('sandbox', static function (string $method, string $url, array $headers, string $body) use (&$capturedAmounts): array {
            $payload = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
            $capturedAmounts[$payload['currency']] = $payload['amount'];

            return [
                'status' => 201,
                'body'   => json_encode([
                    'invoice_id'  => 'inv_fmt_' . strtolower($payload['currency']),
                    'project_id'  => $payload['project_id'],
                    'status'      => 'awaiting_client',
                    'is_test'     => true,
                    'payment_url' => 'https://pay.paymos.io/i/inv_fmt_' . strtolower($payload['currency']),
                    'order'       => [
                        'external_id' => $payload['external_order_id'],
                        'amount'      => $payload['amount'],
                        'currency'    => $payload['currency'],
                    ],
                ], JSON_THROW_ON_ERROR),
            ];
        });

        $module->payment_area(['checkout_id' => 601, 'amount' => 1500, 'currency' => 'JPY']);
        $module->payment_area(['checkout_id' => 602, 'amount' => '12.5', 'currency' => 'KWD']);
        $module->payment_area(['checkout_id' => 603, 'amount' => '0.025', 'currency' => 'XAUT']);

        self::assertSame('1500', $capturedAmounts['JPY']);
        self::assertSame('12.500', $capturedAmounts['KWD']);
        self::assertSame('0.025000', $capturedAmounts['XAUT']);
    }

    public function testDeterministicZipBuilderWithOutputFlagAndVersionAgnosticName(): void
    {
        require_once dirname(__DIR__) . '/scripts/build-zip.php';

        $pluginRoot = dirname(__DIR__);
        $out1 = $this->tempDir . '/Paymos-WISECP-' . Constants::PLUGIN_VERSION . '-run1.zip';
        $out2 = $this->tempDir . '/Paymos-WISECP-' . Constants::PLUGIN_VERSION . '-run2.zip';

        $res1 = \Paymos\Wisecp\Build\buildReleaseArchive($pluginRoot, $out1);
        $res2 = \Paymos\Wisecp\Build\buildReleaseArchive($pluginRoot, $out2);

        self::assertSame(Constants::PLUGIN_VERSION, $res1['version']);
        self::assertSame($res1['sha256'], $res2['sha256'], 'Pure-PHP PKZIP builder must be byte-for-byte deterministic');
        self::assertTrue(is_file($out1));

        $entries = \Paymos\Wisecp\Build\listZipEntries($out1);
        self::assertContains('coremio/modules/Payment/Paymos/Paymos.php', $entries);
        self::assertContains('coremio/modules/Payment/Paymos/config.php', $entries);
        self::assertContains('coremio/modules/Payment/Paymos/controllers/settings.php', $entries);
        self::assertContains('coremio/modules/Payment/Paymos/lang/en.php', $entries);
        self::assertContains('coremio/modules/Payment/Paymos/lang/tr.php', $entries);
        self::assertContains('coremio/modules/Payment/Paymos/src/Constants.php', $entries);
        self::assertContains('coremio/modules/Payment/Paymos/src/WebhookProcessor.php', $entries);
        self::assertContains('README.md', $entries);
        self::assertContains('LICENSE', $entries);

        foreach ($entries as $entry) {
            self::assertFalse(
                (bool) preg_match('#^(tests|vendor|\.github|scripts|dist)/|^(composer\.json|phpunit\.xml\.dist|\.gitignore)$#', $entry),
                "Non-runtime entry leaked into ZIP: {$entry}"
            );
        }
    }

    /**
     * @param callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null $transport
     */
    private function makeConfiguredModule(string $env = 'live', ?callable $transport = null): Paymos
    {
        $store = new FileStateStore($this->tempDir . '/wisecp_state.json');
        $module = new Paymos(null, $store, static fn(): int => self::NOW);
        $module->setConfig([
            'meta' => [
                'name'    => 'Paymos',
                'version' => Constants::PLUGIN_VERSION,
                'logo'    => 'logo.svg',
            ],
            'status'   => true,
            'settings' => [
                'environment'              => $env,
                'project_id'               => 'prj_wisecp_1',
                'live_api_key'             => 'pk_live_wisecp_key',
                'live_api_secret'          => 'sk_live_wisecp_secret',
                'live_webhook_secret'      => self::LIVE_WEBHOOK_SECRET,
                'live_prev_webhook_secret' => '',
                'test_api_key'             => 'pk_test_wisecp_key',
                'test_api_secret'          => 'sk_test_wisecp_secret',
                'test_webhook_secret'      => self::TEST_WEBHOOK_SECRET,
                'test_prev_webhook_secret' => '',
                'customer_fee_percent'     => 0,
                'webhook_tolerance'        => 300,
            ],
        ]);
        if ($transport !== null) {
            $module->setTransport($transport);
        }

        return $module;
    }

    private function removeDirectory(string $dir): void
    {
        if ($dir === '' || !is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $path = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_dir($path)) {
                    $this->removeDirectory($path);
                } else {
                    @unlink($path);
                }
            }
        }
        @rmdir($dir);
    }
}

<?php

/**
 * Security, Webhook HTTP Matrix, Zero-Oracle, Reverse-Verification, Cross-Env Isolation,
 * FileStateStore flock() Persistence & O(N) Redactor Tests.
 *
 * @package Paymos\Wisecp\Tests
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp\Tests;

use Paymos\Wisecp\Client;
use Paymos\Wisecp\Constants;
use Paymos\Wisecp\FileStateStore;
use Paymos\Wisecp\ProblemDetails;
use Paymos\Wisecp\Redactor;
use Paymos\Wisecp\WebhookProcessor;
use Paymos\Wisecp\WebhookVerifier;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class SecurityAndWebhookTest extends TestCase
{
    private const NOW = 1700000000;
    private const WEBHOOK_SECRET = 'whsec_primary_test_secret_123';
    private const PREV_WEBHOOK_SECRET = 'whsec_rotated_previous_secret_456';

    private string $tempDir = '';

    protected function setUp(): void
    {
        $this->tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos-wisecp-sec-' . bin2hex(random_bytes(6));
        mkdir($this->tempDir, 0700, true);
    }

    protected function tearDown(): void
    {
        $this->removeDirectory($this->tempDir);
    }

    public function testHttpStatusMatrix405415413400AndCharsetUtf8Allowed(): void
    {
        $store = new FileStateStore($this->tempDir . '/state.json');
        $store->saveOrderAttempt('wisecp-100', [
            'order_id'          => 100,
            'external_order_id' => 'wisecp-100',
            'invoice_id'        => 'inv_100',
            'is_test'           => false,
            'project_id'        => 'prj_live_1',
            'amount'            => '25.00',
            'currency'          => 'USD',
            'status'            => 'awaiting_client',
            'manual_review'     => false,
            'notes'             => [],
        ]);

        $getCalls = 0;
        $client = $this->makeLiveClient(function () use (&$getCalls): array {
            $getCalls++;

            return [
                'status' => 200,
                'body'   => json_encode([
                    'invoice_id' => 'inv_100',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => [
                        'external_id' => 'wisecp-100',
                        'amount'      => '25.00',
                        'currency'    => 'USD',
                    ],
                ], JSON_THROW_ON_ERROR),
            ];
        });

        $processor = new WebhookProcessor($client, $store, self::WEBHOOK_SECRET, self::PREV_WEBHOOK_SECRET, 300, false, 'prj_live_1', static fn(): int => self::NOW);

        // 405 Method Not Allowed
        $res405 = $processor->process('GET', ['Content-Type' => 'application/json'], '{}');
        self::assertSame(405, $res405['status']);
        self::assertSame('POST', $res405['headers']['Allow'] ?? null);
        self::assertSame(Constants::PROBLEM_CONTENT_TYPE, $res405['headers']['Content-Type']);

        // 415 Unsupported Media Type (text/plain, missing Content-Type, gzip Content-Encoding)
        $res415Plain = $processor->process('POST', ['Content-Type' => 'text/plain'], '{}');
        self::assertSame(415, $res415Plain['status']);

        $res415Missing = $processor->process('POST', [], '{}');
        self::assertSame(415, $res415Missing['status']);

        $res415Gzip = $processor->process('POST', ['Content-Type' => 'application/json', 'Content-Encoding' => 'gzip'], '{}');
        self::assertSame(415, $res415Gzip['status']);

        // 413 Payload Too Large (> 1 MiB)
        $oversizedBody = str_repeat('a', Constants::MAX_WEBHOOK_BODY_BYTES + 1);
        $res413 = $processor->process('POST', ['Content-Type' => 'application/json'], $oversizedBody);
        self::assertSame(413, $res413['status']);

        // 400 Bad Request: missing is_test, string "false", integer 0, duplicate JSON keys, depth > 32
        $badPayloads = [
            '{"event_id":"evt_no_istest","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_100"}}',
            '{"event_id":"evt_str_istest","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_100","is_test":"false"}}',
            '{"event_id":"evt_int_istest","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_100","is_test":0}}',
            '{"event_id":"evt_dup","event_id":"evt_dup2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_100","is_test":false}}',
            '{not valid json',
            str_repeat('{"a":', 35) . '1' . str_repeat('}', 35),
        ];
        foreach ($badPayloads as $badBody) {
            $sig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $badBody);
            $res400 = $processor->process('POST', [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => $sig,
            ], $badBody);
            self::assertSame(400, $res400['status'], 'Expected 400 for payload: ' . substr($badBody, 0, 80));
        }

        // Valid Content-Type: application/json; charset=utf-8 MUST be accepted (200)
        $validBody = json_encode([
            'event_id'    => 'evt_charset_ok',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_100',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => [
                    'external_id' => 'wisecp-100',
                    'amount'      => '25.00',
                    'currency'    => 'USD',
                ],
            ],
        ], JSON_THROW_ON_ERROR);
        $validSig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $validBody);

        $settled = 0;
        $res200 = $processor->process('POST', [
            'Content-Type'        => 'application/json; charset=utf-8',
            'X-Webhook-Signature' => $validSig,
        ], $validBody, [
            'onInvoiceSettled' => static function () use (&$settled): void {
                $settled++;
            },
        ]);

        self::assertSame(200, $res200['status']);
        self::assertSame('settled', $res200['action']);
        self::assertSame(1, $getCalls);
        self::assertSame(1, $settled);
    }

    public function testUniformZeroOracle401AndDualSecretRotationAndZeroTolerance(): void
    {
        $store = new FileStateStore($this->tempDir . '/oracle.json');
        $client = $this->makeLiveClient(static fn(): array => ['status' => 200, 'body' => '{}']);
        $body = '{"event_id":"evt_auth","event_type":"invoice.confirming","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":false}}';
        $validSig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $body);
        $badSig = 't=' . self::NOW . ',v1=' . str_repeat('a', 64);
        $expiredSig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW - 600, $body);

        $configuredProc = new WebhookProcessor($client, $store, self::WEBHOOK_SECRET, self::PREV_WEBHOOK_SECRET, 300, false, 'prj_live_1', static fn(): int => self::NOW);
        $unconfiguredProc = new WebhookProcessor($client, $store, null, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);

        $responses401 = [
            'bad_hmac'         => $configuredProc->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $badSig], $body),
            'missing_header'   => $configuredProc->process('POST', ['Content-Type' => 'application/json'], $body),
            'alias_header'     => $configuredProc->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $validSig, 'X-Paymos-Signature' => $validSig], $body),
            'duplicate_header' => $configuredProc->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => [$validSig, $badSig]], $body),
            'expired_ts'       => $configuredProc->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $expiredSig], $body),
            'no_secret_valid'  => $unconfiguredProc->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $validSig], $body),
            'no_secret_miss'   => $unconfiguredProc->process('POST', ['Content-Type' => 'application/json'], $body),
        ];

        $baselineBody = $responses401['bad_hmac']['body'];
        $baselineHeaders = $responses401['bad_hmac']['headers'];
        foreach ($responses401 as $case => $resp) {
            self::assertSame(401, $resp['status'], "Expected 401 for {$case}");
            self::assertSame($baselineBody, $resp['body'], "Zero-oracle mismatch in body for {$case}");
            self::assertSame($baselineHeaders, $resp['headers'], "Zero-oracle mismatch in headers for {$case}");
        }

        // Previous rotated webhook secret MUST verify cleanly
        $prevSig = WebhookVerifier::buildSignatureHeader(self::PREV_WEBHOOK_SECRET, self::NOW, $body);
        $rotRes = $configuredProc->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $prevSig], $body);
        self::assertSame(200, $rotRes['status']);

        // Replay tolerance = 0 explicitly allows skew=0 and rejects skew=1
        $zeroTolProc = new WebhookProcessor($client, $store, self::WEBHOOK_SECRET, null, 0, false, 'prj_live_1', static fn(): int => self::NOW);
        $bodyZero = '{"event_id":"evt_zero_ok","event_type":"invoice.confirming","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":false}}';
        $sigExact = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $bodyZero);
        $sigOff1 = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW - 1, $bodyZero);
        self::assertSame(200, $zeroTolProc->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigExact], $bodyZero)['status']);
        self::assertSame(401, $zeroTolProc->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigOff1], $bodyZero)['status']);
    }

    public function testConcurrentInProgress409AndRollbackOnError500(): void
    {
        $store = new FileStateStore($this->tempDir . '/concurrency.json');
        $store->saveOrderAttempt('wisecp-200', [
            'order_id'          => 200,
            'external_order_id' => 'wisecp-200',
            'invoice_id'        => 'inv_200',
            'is_test'           => false,
            'project_id'        => 'prj_live_1',
            'amount'            => '50.00',
            'currency'          => 'EUR',
            'status'            => 'awaiting_client',
            'manual_review'     => false,
            'notes'             => [],
        ]);

        // Pre-claim evt_busy as in_progress to simulate concurrent worker
        self::assertSame('claimed', $store->tryClaimEvent('evt_busy', self::NOW));

        $client = $this->makeLiveClient(static fn(): array => [
            'status' => 200,
            'body'   => json_encode([
                'invoice_id' => 'inv_200',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'wisecp-200', 'amount' => '50.00', 'currency' => 'EUR'],
            ], JSON_THROW_ON_ERROR),
        ]);
        $processor = new WebhookProcessor($client, $store, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);

        $busyBody = '{"event_id":"evt_busy","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_200","is_test":false}}';
        $busySig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $busyBody);
        $res409 = $processor->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $busySig], $busyBody);
        self::assertSame(409, $res409['status']);

        // Transient failure during dispatch MUST return 500 and roll back claim so retry succeeds
        $retryBody = '{"event_id":"evt_retry_me","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_200","is_test":false}}';
        $retrySig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $retryBody);

        $res500 = $processor->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $retrySig], $retryBody, [
            'onInvoiceSettled' => static function (): void {
                throw new RuntimeException('Simulated DB lock timeout');
            },
        ]);
        self::assertSame(500, $res500['status']);

        // Retry after claim rollback MUST succeed with 200
        $settled = 0;
        $resRetry200 = $processor->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $retrySig], $retryBody, [
            'onInvoiceSettled' => static function () use (&$settled): void {
                $settled++;
            },
        ]);
        self::assertSame(200, $resRetry200['status']);
        self::assertSame('settled', $resRetry200['action']);
        self::assertSame(1, $settled);
    }

    public function testCrossEnvironmentAndReverseVerificationMismatchesReturn200DedupManualReview(): void
    {
        $cases = [
            'sandbox_webhook_in_live_gateway' => [
                'webhook_is_test' => true,
                'order_is_test'   => false,
                'api_response'    => null, // Must not even need GET when webhook is_test != gateway
                'expect_get'      => 0,
            ],
            'sandbox_stored_order_in_live_gateway' => [
                'webhook_is_test' => false,
                'order_is_test'   => true,
                'api_response'    => null,
                'expect_get'      => 0,
            ],
            'reverse_verify_status_mismatch' => [
                'webhook_is_test' => false,
                'order_is_test'   => false,
                'api_response'    => [
                    'invoice_id' => 'inv_mm',
                    'project_id' => 'prj_live_1',
                    'status'     => 'awaiting_payment',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-mm', 'amount' => '100.00', 'currency' => 'USD'],
                ],
                'expect_get'      => 1,
            ],
            'reverse_verify_is_test_mismatch' => [
                'webhook_is_test' => false,
                'order_is_test'   => false,
                'api_response'    => [
                    'invoice_id' => 'inv_mm',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => true,
                    'order'      => ['external_id' => 'wisecp-mm', 'amount' => '100.00', 'currency' => 'USD'],
                ],
                'expect_get'      => 1,
            ],
            'reverse_verify_project_mismatch' => [
                'webhook_is_test' => false,
                'order_is_test'   => false,
                'api_response'    => [
                    'invoice_id' => 'inv_mm',
                    'project_id' => 'prj_other_999',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-mm', 'amount' => '100.00', 'currency' => 'USD'],
                ],
                'expect_get'      => 1,
            ],
            'reverse_verify_amount_mismatch' => [
                'webhook_is_test' => false,
                'order_is_test'   => false,
                'api_response'    => [
                    'invoice_id' => 'inv_mm',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-mm', 'amount' => '1.00', 'currency' => 'USD'],
                ],
                'expect_get'      => 1,
            ],
            'reverse_verify_currency_mismatch' => [
                'webhook_is_test' => false,
                'order_is_test'   => false,
                'api_response'    => [
                    'invoice_id' => 'inv_mm',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-mm', 'amount' => '100.00', 'currency' => 'EUR'],
                ],
                'expect_get'      => 1,
            ],
        ];

        foreach ($cases as $name => $cfg) {
            $store = new FileStateStore($this->tempDir . "/case_{$name}.json");
            $store->saveOrderAttempt('wisecp-mm', [
                'order_id'          => 999,
                'external_order_id' => 'wisecp-mm',
                'invoice_id'        => 'inv_mm',
                'is_test'           => $cfg['order_is_test'],
                'project_id'        => 'prj_live_1',
                'amount'            => '100.00',
                'currency'          => 'USD',
                'status'            => 'awaiting_client',
                'manual_review'     => false,
                'notes'             => [],
            ]);

            $getCalls = 0;
            $client = $this->makeLiveClient(static function () use (&$getCalls, $cfg): array {
                $getCalls++;

                return [
                    'status' => 200,
                    'body'   => json_encode($cfg['api_response'] ?? [], JSON_THROW_ON_ERROR),
                ];
            });

            $processor = new WebhookProcessor($client, $store, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);
            $eventId = 'evt_' . $name;
            $body = json_encode([
                'event_id'    => $eventId,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => 'inv_mm',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => $cfg['webhook_is_test'],
                    'order'      => [
                        'external_id' => 'wisecp-mm',
                        'amount'      => '100.00',
                        'currency'    => 'USD',
                    ],
                ],
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $body);

            $settled = 0;
            $manualReviews = 0;
            $res = $processor->process('POST', [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => $sig,
            ], $body, [
                'onInvoiceSettled' => static function () use (&$settled): void {
                    $settled++;
                },
                'onManualReview' => static function () use (&$manualReviews): void {
                    $manualReviews++;
                },
            ]);

            self::assertSame(200, $res['status'], "Expected 200 to prevent retry storm for {$name}");
            self::assertTrue($res['manual_review'], "Expected manual_review=true for {$name}");
            self::assertSame(0, $settled, "Order MUST NOT settle for {$name}");
            self::assertSame(1, $manualReviews, "Expected manual review callback for {$name}");
            self::assertSame($cfg['expect_get'], $getCalls, "Unexpected GET count for {$name}");

            // Order must remain unsettled and marked manual_review on disk
            $reloadedStore = new FileStateStore($this->tempDir . "/case_{$name}.json");
            $stored = $reloadedStore->findOrderAttempt('wisecp-mm');
            self::assertNotNull($stored);
            self::assertSame('awaiting_client', $stored['status']);
            self::assertTrue($stored['manual_review']);
            self::assertSame('processed', $reloadedStore->tryClaimEvent($eventId, self::NOW));
        }
    }

    public function testLinearRedactorAndProblemDetailsNeverLeakSecrets(): void
    {
        $raw = implode(' ', [
            'pk_live_abc123456',
            'pk_test_def123456',
            'rk_live_ghi123456',
            'rk_test_jkl123456',
            'sk_live_mno123456',
            'sk_test_pqr123456',
            'rs_live_stu123456',
            'rs_test_vwx123456',
            'whsec_secret987654',
            'wgt_widget555555',
            'Authorization: HMAC-SHA256 pk_live_abc123456:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
            'v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        ]);

        $redacted = Redactor::redactSecrets($raw);
        foreach ([
            'abc123456', 'def123456', 'ghi123456', 'jkl123456',
            'mno123456', 'pqr123456', 'stu123456', 'vwx123456',
            'secret987654', 'widget555555', 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
            '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        ] as $needle) {
            self::assertStringNotContainsString($needle, $redacted);
        }

        // Encoded evasion (\uXXXX & %XX) must also be redacted
        $escaped = 'leaked=%73%6b%5f%6c%69%76%65%5fsupersecret99 and \u0077\u0068\u0073\u0065\u0063\u005fencoded99';
        $redactedEscaped = Redactor::redactSecrets($escaped);
        self::assertStringNotContainsString('supersecret99', $redactedEscaped);
        self::assertStringNotContainsString('encoded99', $redactedEscaped);

        // Normal English prose preserved
        self::assertSame('Basic authentication failed', Redactor::redactSecrets('Basic authentication failed'));

        // Strictly O(N) on adversarial Basic+foo!+ repetition
        $adversarial = str_repeat('Basic+foo!+', 2000) . '="';
        $t0 = microtime(true);
        Redactor::redactSecrets($adversarial);
        $elapsed = microtime(true) - $t0;
        self::assertLessThan(1.0, $elapsed, 'O(N) redactor took too long on adversarial input');

        // Upstream RFC 9457 ProblemDetails must strip secrets
        $upstreamBody = json_encode([
            'type'   => 'about:blank',
            'title'  => 'Unauthorized',
            'status' => 401,
            'detail' => 'Bad key sk_live_secret_do_not_leak',
            'code'   => 'authentication',
        ], JSON_THROW_ON_ERROR);
        $pd = ProblemDetails::fromUpstream(401, $upstreamBody, ['sk_live_secret_do_not_leak']);
        self::assertStringNotContainsString('secret_do_not_leak', $pd->toJson());
        self::assertStringContainsString('[REDACTED]', $pd->getDetail());
    }

    public function testFileStateStorePersistenceAndInvalidUtf8AuthOrdering(): void
    {
        $stateFile = $this->tempDir . '/persist_state.json';
        $store = new FileStateStore($stateFile);

        self::assertSame('claimed', $store->tryClaimEvent('evt_p1', self::NOW));
        self::assertSame('in_progress', $store->tryClaimEvent('evt_p1', self::NOW + 10));
        $store->releaseEventClaim('evt_p1');
        self::assertSame('claimed', $store->tryClaimEvent('evt_p1', self::NOW + 11));
        $store->markEventProcessed('evt_p1', self::NOW + 12);
        // releaseEventClaim MUST NEVER erase an already processed event
        $store->releaseEventClaim('evt_p1');
        self::assertSame('processed', $store->tryClaimEvent('evt_p1', self::NOW + 13));

        $store->saveOrderAttempt('wisecp-777', [
            'order_id'   => 777,
            'invoice_id' => 'inv_777',
            'is_test'    => true,
            'project_id' => 'prj_test_1',
            'amount'     => '10.00',
            'currency'   => 'USD',
            'status'     => 'awaiting_client',
            'notes'      => ['note-1'],
        ]);

        // Reload in a fresh FileStateStore instance to confirm real disk persistence
        $reloaded = new FileStateStore($stateFile);
        $byOrder = $reloaded->findOrderAttempt('wisecp-777');
        $byInv = $reloaded->findOrderAttemptByInvoiceId('inv_777');
        self::assertNotNull($byOrder);
        self::assertNotNull($byInv);
        self::assertSame('inv_777', $byOrder['invoice_id']);
        self::assertSame('wisecp-777', $byInv['external_order_id']);
        self::assertTrue($byOrder['is_test']);

        // Invalid UTF-8 bytes: unauthenticated -> 401 (zero oracle), signed -> 400
        $client = $this->makeLiveClient(static fn(): array => ['status' => 200, 'body' => '{}']);
        $processor = new WebhookProcessor($client, $reloaded, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);

        $badUtf8 = "\xFF\xFE\xFD";
        $unauth = $processor->process('POST', [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => 't=' . self::NOW . ',v1=' . str_repeat('b', 64),
        ], $badUtf8);
        self::assertSame(401, $unauth['status']);

        $signedBadUtf8 = 't=' . self::NOW . ',v1=' . hash_hmac('sha256', self::NOW . '.' . $badUtf8, self::WEBHOOK_SECRET);
        $authBad = $processor->process('POST', [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $signedBadUtf8,
        ], $badUtf8);
        self::assertSame(400, $authBad['status']);
    }

    public function testReverseVerifyNonTransient4xxReturns200ManualReviewWhile503And429Retry(): void
    {
        // Non-transient 4xx (400, 403, 404, 410) -> 200 OK + manual_review + committed dedup (no retry storm)
        foreach ([400, 403, 404, 410] as $status4xx) {
            $store = new FileStateStore($this->tempDir . "/rev_{$status4xx}.json");
            $store->saveOrderAttempt('wisecp-r4xx', [
                'order_id'          => 404,
                'external_order_id' => 'wisecp-r4xx',
                'invoice_id'        => 'inv_r4xx',
                'is_test'           => false,
                'project_id'        => 'prj_live_1',
                'amount'            => '30.00',
                'currency'          => 'USD',
                'status'            => 'awaiting_client',
                'manual_review'     => false,
                'notes'             => [],
            ]);

            $client = new Client(
                'pk_live_key123',
                'sk_live_secret123',
                'prj_live_1',
                Constants::API_BASE_URL,
                15,
                static fn(): array => [
                    'status' => $status4xx,
                    'body'   => json_encode([
                        'type'   => 'about:blank',
                        'title'  => 'Client Error',
                        'status' => $status4xx,
                        'detail' => 'Invoice lookup rejected.',
                        'code'   => 'not_found',
                    ], JSON_THROW_ON_ERROR),
                ],
                static fn(): int => self::NOW,
                false,
                0
            );

            $processor = new WebhookProcessor($client, $store, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);
            $eventId = 'evt_r4xx_' . $status4xx;
            $body = json_encode([
                'event_id'    => $eventId,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => 'inv_r4xx',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-r4xx', 'amount' => '30.00', 'currency' => 'USD'],
                ],
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $body);

            $settled = 0;
            $manualReviews = 0;
            $res = $processor->process('POST', [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => $sig,
            ], $body, [
                'onInvoiceSettled' => static function () use (&$settled): void {
                    $settled++;
                },
                'onManualReview' => static function () use (&$manualReviews): void {
                    $manualReviews++;
                },
            ]);

            self::assertSame(200, $res['status'], "Expected 200 on non-transient HTTP {$status4xx}");
            self::assertTrue($res['manual_review'], "Expected manual_review=true on HTTP {$status4xx}");
            self::assertSame('reverse_verify_http_' . $status4xx, $res['reason']);
            self::assertSame(0, $settled);
            self::assertSame(1, $manualReviews);
            self::assertSame('processed', $store->tryClaimEvent($eventId, self::NOW));
            self::assertSame('awaiting_client', $store->findOrderAttempt('wisecp-r4xx')['status'] ?? null);
        }

        // Transient 503 and 429 -> 500 Internal Server Error + releaseEventClaim (retryable!)
        foreach ([503, 429] as $transientStatus) {
            $store = new FileStateStore($this->tempDir . "/rev_{$transientStatus}.json");
            $store->saveOrderAttempt('wisecp-r5xx', [
                'order_id'          => 503,
                'external_order_id' => 'wisecp-r5xx',
                'invoice_id'        => 'inv_r5xx',
                'is_test'           => false,
                'project_id'        => 'prj_live_1',
                'amount'            => '30.00',
                'currency'          => 'USD',
                'status'            => 'awaiting_client',
                'manual_review'     => false,
                'notes'             => [],
            ]);

            $client = new Client(
                'pk_live_key123',
                'sk_live_secret123',
                'prj_live_1',
                Constants::API_BASE_URL,
                15,
                static fn(): array => [
                    'status' => $transientStatus,
                    'body'   => '{"title":"Temporarily Unavailable","status":' . $transientStatus . ',"detail":"Try later."}',
                ],
                static fn(): int => self::NOW,
                false,
                0
            );

            $processor = new WebhookProcessor($client, $store, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);
            $eventId = 'evt_transient_' . $transientStatus;
            $body = json_encode([
                'event_id'    => $eventId,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => 'inv_r5xx',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-r5xx', 'amount' => '30.00', 'currency' => 'USD'],
                ],
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $body);

            $res = $processor->process('POST', [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => $sig,
            ], $body);

            self::assertSame(500, $res['status'], "Expected retryable 500 on transient HTTP {$transientStatus}");
            self::assertSame('claimed', $store->tryClaimEvent($eventId, self::NOW), 'Claim must be released after transient error');
        }
    }

    public function testFileStateStoreRejectsSymlinksAndDirectoryTarget(): void
    {
        // Reject when target file path points to an existing directory
        $dirAsFile = $this->tempDir . '/dir_as_file';
        mkdir($dirAsFile, 0700, true);
        $dirStore = new FileStateStore($dirAsFile);
        $dirThrew = false;
        try {
            $dirStore->tryClaimEvent('evt_dir', self::NOW);
        } catch (RuntimeException) {
            $dirThrew = true;
        }
        self::assertTrue($dirThrew, 'FileStateStore must reject a directory as the state file path');

        // Deterministic symlink guard verification (runs on all OSes including unprivileged Windows)
        $symFilePath = $this->tempDir . '/simulated_sym_state.json';
        $symFileStore = new FileStateStore($symFilePath, 300, static fn(string $p): bool => $p === $symFilePath);
        $simFileThrew = false;
        try {
            $symFileStore->tryClaimEvent('evt_sim_file', self::NOW);
        } catch (RuntimeException $e) {
            $simFileThrew = str_contains(strtolower($e->getMessage()), 'symbolic link');
        }
        self::assertTrue($simFileThrew, 'FileStateStore must refuse symlinked state file path');

        $symDirPath = $this->tempDir . '/simulated_sym_dir';
        $symDirStore = new FileStateStore($symDirPath . '/state.json', 300, static fn(string $p): bool => $p === $symDirPath);
        $simDirThrew = false;
        try {
            $symDirStore->tryClaimEvent('evt_sim_dir', self::NOW);
        } catch (RuntimeException $e) {
            $simDirThrew = str_contains(strtolower($e->getMessage()), 'symbolic link');
        }
        self::assertTrue($simDirThrew, 'FileStateStore must refuse symlinked state directory');

        // Real filesystem symlink verification when OS permits symlink() (Linux/macOS CI and elevated Windows)
        $targetFile = $this->tempDir . '/real_state.json';
        file_put_contents($targetFile, '{}');
        $linkFile = $this->tempDir . '/link_state.json';
        if (@symlink($targetFile, $linkFile)) {
            $linkStore = new FileStateStore($linkFile);
            $linkThrew = false;
            try {
                $linkStore->tryClaimEvent('evt_sym_file', self::NOW);
            } catch (RuntimeException $e) {
                $linkThrew = str_contains(strtolower($e->getMessage()), 'symbolic link');
            }
            @unlink($linkFile);
            self::assertTrue($linkThrew, 'FileStateStore must refuse real symlinked state files');
        }

        $targetDir = $this->tempDir . '/real_dir';
        mkdir($targetDir, 0700, true);
        $linkDir = $this->tempDir . '/link_dir';
        if (@symlink($targetDir, $linkDir)) {
            $dirLinkStore = new FileStateStore($linkDir . DIRECTORY_SEPARATOR . 'state.json');
            $dirLinkThrew = false;
            try {
                $dirLinkStore->tryClaimEvent('evt_sym_dir', self::NOW);
            } catch (RuntimeException $e) {
                $dirLinkThrew = str_contains(strtolower($e->getMessage()), 'symbolic link');
            }
            @rmdir($linkDir);
            @unlink($linkDir);
            self::assertTrue($dirLinkThrew, 'FileStateStore must refuse real symlinked state directories');
        }
    }

    public function testReverseVerifyFailClosedCasesAThroughEAndFallbackLookup(): void
    {
        \Transactions::reset();

        // Cases A, C, D1, D2, E: authoritative GET response anomalies MUST fail closed into 200 + manual_review + committed dedup
        $failClosedCases = [
            'case_a_missing_order' => [
                'api_response' => [
                    'invoice_id' => 'inv_fc_1',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                ],
                'expected_reason' => 'reverse_verify_missing_order',
            ],
            'case_c_empty_amount' => [
                'api_response' => [
                    'invoice_id' => 'inv_fc_1',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-fc-1', 'amount' => '', 'currency' => 'USD'],
                ],
                'expected_reason' => 'reverse_verify_invalid_amount',
            ],
            'case_c_zero_amount' => [
                'api_response' => [
                    'invoice_id' => 'inv_fc_1',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-fc-1', 'amount' => '0', 'currency' => 'USD'],
                ],
                'expected_reason' => 'reverse_verify_invalid_amount',
            ],
            'case_c_negative_amount' => [
                'api_response' => [
                    'invoice_id' => 'inv_fc_1',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-fc-1', 'amount' => '-10.00', 'currency' => 'USD'],
                ],
                'expected_reason' => 'reverse_verify_invalid_amount',
            ],
            'case_d1_unsupported_currency' => [
                'api_response' => [
                    'invoice_id' => 'inv_fc_1',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-fc-1', 'amount' => '50.00', 'currency' => 'BTC'],
                ],
                'expected_reason' => 'reverse_verify_unsupported_currency',
            ],
            'case_d2_missing_project_id' => [
                'api_response' => [
                    'invoice_id' => 'inv_fc_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'wisecp-fc-1', 'amount' => '50.00', 'currency' => 'USD'],
                ],
                'expected_reason' => 'reverse_verify_missing_project_id',
            ],
            'case_e_omitted_external_id' => [
                'api_response' => [
                    'invoice_id' => 'inv_fc_1',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['amount' => '50.00', 'currency' => 'USD'],
                ],
                'expected_reason' => 'reverse_verify_missing_external_id',
            ],
            'case_e_empty_external_id' => [
                'api_response' => [
                    'invoice_id' => 'inv_fc_1',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => '   ', 'amount' => '50.00', 'currency' => 'USD'],
                ],
                'expected_reason' => 'reverse_verify_missing_external_id',
            ],
        ];

        foreach ($failClosedCases as $caseName => $spec) {
            $store = new FileStateStore($this->tempDir . "/v4_{$caseName}.json");
            $store->saveOrderAttempt('wisecp-fc-1', [
                'order_id'          => 901,
                'external_order_id' => 'wisecp-fc-1',
                'invoice_id'        => 'inv_fc_1',
                'is_test'           => false,
                'project_id'        => 'prj_live_1',
                'amount'            => '50.00',
                'currency'          => 'USD',
                'status'            => 'awaiting_client',
                'manual_review'     => false,
                'notes'             => [],
            ]);

            $client = $this->makeLiveClient(static fn(): array => [
                'status' => 200,
                'body'   => json_encode($spec['api_response'], JSON_THROW_ON_ERROR),
            ]);
            $processor = new WebhookProcessor($client, $store, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);

            $eventId = 'evt_' . $caseName;
            $body = json_encode([
                'event_id'    => $eventId,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => 'inv_fc_1',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => [
                        'external_id' => 'wisecp-fc-1',
                        'amount'      => '50.00',
                        'currency'    => 'USD',
                    ],
                ],
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $body);

            $settled = 0;
            $manualReviews = 0;
            $res = $processor->process('POST', [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => $sig,
            ], $body, [
                'onInvoiceSettled' => static function () use (&$settled): void {
                    $settled++;
                },
                'onManualReview' => static function () use (&$manualReviews): void {
                    $manualReviews++;
                },
            ]);

            self::assertSame(200, $res['status'], "Expected 200 for {$caseName}");
            self::assertTrue($res['manual_review'], "Expected manual_review=true for {$caseName}");
            self::assertSame($spec['expected_reason'], $res['reason'], "Unexpected reason for {$caseName}");
            self::assertSame(0, $settled, "Order MUST NOT settle for {$caseName}");
            self::assertSame(1, $manualReviews, "Expected manual review callback for {$caseName}");
            self::assertSame('processed', $store->tryClaimEvent($eventId, self::NOW), "Event must be committed in dedup for {$caseName}");
            self::assertSame('awaiting_client', $store->findOrderAttempt('wisecp-fc-1')['status'] ?? null);
        }

        // Case E end-to-end through Paymos::callback_process() verifying ZERO Transactions::successful() calls
        $moduleStore = new FileStateStore($this->tempDir . '/v4_case_e_module.json');
        $moduleStore->saveOrderAttempt('wisecp-e2e-e', [
            'order_id'          => 902,
            'external_order_id' => 'wisecp-e2e-e',
            'invoice_id'        => 'inv_e2e_e',
            'is_test'           => false,
            'project_id'        => 'prj_live_1',
            'amount'            => '50.00',
            'currency'          => 'USD',
            'status'            => 'awaiting_client',
            'manual_review'     => false,
            'notes'             => [],
        ]);
        $module = new \Paymos(null, $moduleStore, static fn(): int => self::NOW);
        $module->setConfig([
            'meta'     => ['name' => 'Paymos', 'version' => Constants::PLUGIN_VERSION],
            'status'   => true,
            'settings' => [
                'environment'         => 'live',
                'project_id'          => 'prj_live_1',
                'live_api_key'        => 'pk_live_key123',
                'live_api_secret'     => 'sk_live_secret123',
                'live_webhook_secret' => self::WEBHOOK_SECRET,
                'webhook_tolerance'   => 300,
            ],
        ]);
        $module->setTransport(static fn(): array => [
            'status' => 200,
            'body'   => json_encode([
                'invoice_id' => 'inv_e2e_e',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['amount' => '50.00', 'currency' => 'USD'],
            ], JSON_THROW_ON_ERROR),
        ]);
        $e2eBody = json_encode([
            'event_id'    => 'evt_e2e_missing_ext',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_e2e_e',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'wisecp-e2e-e', 'amount' => '50.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $e2eSig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $e2eBody);
        $e2eRes = $module->callback_process([
            'method'    => 'POST',
            'headers'   => ['Content-Type' => 'application/json; charset=utf-8', 'X-Webhook-Signature' => $e2eSig],
            'raw_body'  => $e2eBody,
            'emit_http' => false,
        ]);
        self::assertSame(200, $e2eRes['status']);
        self::assertTrue($e2eRes['manual_review']);
        self::assertSame('reverse_verify_missing_external_id', $e2eRes['reason']);
        self::assertCount(0, \Transactions::$successfulCalls);
        self::assertSame('processed', $moduleStore->tryClaimEvent('evt_e2e_missing_ext', self::NOW));

        // Case B: fallback lookup findOrderAttempt($authExternalId) after GET (webhook omits order.external_id and invoice_id isn't indexed yet)
        // B1: fallback hits sandbox stored order while gateway is live -> MUST block cross-env
        $fbStore1 = new FileStateStore($this->tempDir . '/v4_fb_xenv.json');
        $fbStore1->saveOrderAttempt('wisecp-fb-xenv', [
            'order_id'          => 910,
            'external_order_id' => 'wisecp-fb-xenv',
            'invoice_id'        => '',
            'is_test'           => true,
            'project_id'        => 'prj_live_1',
            'amount'            => '75.00',
            'currency'          => 'USD',
            'status'            => 'awaiting_client',
            'manual_review'     => false,
            'notes'             => [],
        ]);
        $fbClient1 = $this->makeLiveClient(static fn(): array => [
            'status' => 200,
            'body'   => json_encode([
                'invoice_id' => 'inv_fb_xenv',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'wisecp-fb-xenv', 'amount' => '75.00', 'currency' => 'USD'],
            ], JSON_THROW_ON_ERROR),
        ]);
        $fbProc1 = new WebhookProcessor($fbClient1, $fbStore1, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);
        $fbBody1 = json_encode([
            'event_id'    => 'evt_fb_xenv',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_fb_xenv',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
            ],
        ], JSON_THROW_ON_ERROR);
        $fbSig1 = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $fbBody1);
        $fbSettled1 = 0;
        $fbRes1 = $fbProc1->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $fbSig1], $fbBody1, [
            'onInvoiceSettled' => static function () use (&$fbSettled1): void {
                $fbSettled1++;
            },
        ]);
        self::assertSame(200, $fbRes1['status']);
        self::assertTrue($fbRes1['manual_review']);
        self::assertSame('cross_environment_mismatch', $fbRes1['reason']);
        self::assertSame(0, $fbSettled1);
        self::assertSame('processed', $fbStore1->tryClaimEvent('evt_fb_xenv', self::NOW));

        // B2: fallback hits already-paid terminal order on invoice.expired -> MUST block terminal rollback
        $fbStore2 = new FileStateStore($this->tempDir . '/v4_fb_term.json');
        $fbStore2->saveOrderAttempt('wisecp-fb-term', [
            'order_id'          => 911,
            'external_order_id' => 'wisecp-fb-term',
            'invoice_id'        => '',
            'is_test'           => false,
            'project_id'        => 'prj_live_1',
            'amount'            => '75.00',
            'currency'          => 'USD',
            'status'            => 'paid',
            'manual_review'     => false,
            'notes'             => [],
        ]);
        $fbClient2 = $this->makeLiveClient(static fn(): array => [
            'status' => 200,
            'body'   => json_encode([
                'invoice_id' => 'inv_fb_term',
                'project_id' => 'prj_live_1',
                'status'     => 'expired',
                'is_test'    => false,
                'order'      => ['external_id' => 'wisecp-fb-term', 'amount' => '75.00', 'currency' => 'USD'],
            ], JSON_THROW_ON_ERROR),
        ]);
        $fbProc2 = new WebhookProcessor($fbClient2, $fbStore2, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);
        $fbBody2 = json_encode([
            'event_id'    => 'evt_fb_term',
            'event_type'  => 'invoice.expired',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_fb_term',
                'project_id' => 'prj_live_1',
                'status'     => 'expired',
                'is_test'    => false,
            ],
        ], JSON_THROW_ON_ERROR);
        $fbSig2 = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $fbBody2);
        $fbRes2 = $fbProc2->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $fbSig2], $fbBody2);
        self::assertSame(200, $fbRes2['status']);
        self::assertTrue($fbRes2['manual_review']);
        self::assertSame('terminal_rollback_blocked', $fbRes2['reason']);
        self::assertSame('paid', $fbStore2->findOrderAttempt('wisecp-fb-term')['status'] ?? null);

        // B3: valid fallback lookup settles ONCE when all invariants match
        $fbStore3 = new FileStateStore($this->tempDir . '/v4_fb_ok.json');
        $fbStore3->saveOrderAttempt('wisecp-fb-ok', [
            'order_id'          => 912,
            'external_order_id' => 'wisecp-fb-ok',
            'invoice_id'        => '',
            'is_test'           => false,
            'project_id'        => 'prj_live_1',
            'amount'            => '75.00',
            'currency'          => 'USD',
            'status'            => 'awaiting_client',
            'manual_review'     => false,
            'notes'             => [],
        ]);
        $fbClient3 = $this->makeLiveClient(static fn(): array => [
            'status' => 200,
            'body'   => json_encode([
                'invoice_id' => 'inv_fb_ok',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'wisecp-fb-ok', 'amount' => '75.00', 'currency' => 'USD'],
            ], JSON_THROW_ON_ERROR),
        ]);
        $fbProc3 = new WebhookProcessor($fbClient3, $fbStore3, self::WEBHOOK_SECRET, null, 300, false, 'prj_live_1', static fn(): int => self::NOW);
        $fbBody3 = json_encode([
            'event_id'    => 'evt_fb_ok',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_fb_ok',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
            ],
        ], JSON_THROW_ON_ERROR);
        $fbSig3 = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $fbBody3);
        $fbSettled3 = 0;
        $fbRes3 = $fbProc3->process('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $fbSig3], $fbBody3, [
            'onInvoiceSettled' => static function () use (&$fbSettled3): void {
                $fbSettled3++;
            },
        ]);
        self::assertSame(200, $fbRes3['status']);
        self::assertSame('settled', $fbRes3['action']);
        self::assertSame(1, $fbSettled3);
        self::assertSame('paid', $fbStore3->findOrderAttempt('wisecp-fb-ok')['status'] ?? null);
    }

    /**
     * @param callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>} $transport
     */
    private function makeLiveClient(callable $transport): Client
    {
        return new Client(
            'pk_live_key123',
            'sk_live_secret123',
            'prj_live_1',
            Constants::API_BASE_URL,
            15,
            $transport,
            static fn(): int => self::NOW
        );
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

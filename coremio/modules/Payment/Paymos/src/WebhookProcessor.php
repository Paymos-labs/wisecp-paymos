<?php

/**
 * Paymos Payments for WISECP v5 — Fail-Closed Webhook Processor with Reverse-Verification
 * and Strict Cross-Environment Isolation.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp;

use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Orchestrates full fail-closed Paymos webhook handling:
 * - HTTP status matrix: 405, 415, 413, 400, 401 (zero-oracle), 409 (concurrent), 200, 500 (claim rollback)
 * - Atomic claim-before-dispatch via StateStoreInterface
 * - Strict boolean data.is_test enforcement (400 if missing or non-bool)
 * - Mandatory reverse-verification GET /v1/invoices/{id} on all 5 terminal invoice.* events
 *   (and explicitly skipped on invoice.paid_late, which is note-only without reopening)
 * - Fail-closed cross-environment / project_id / amount / currency mismatch handling:
 *   flags manual_review, records idempotent note, commits event_id dedup, returns 200 OK
 *   (preventing settlement AND preventing 16-hour retry storms)
 * - Monotonic order status transitions (terminal statuses never roll back)
 */
final class WebhookProcessor
{
    private Client $client;
    private StateStoreInterface $store;
    private ?string $webhookSecret;
    private ?string $previousWebhookSecret;
    private int $toleranceSeconds;
    private bool $gatewayIsTest;
    private string $expectedProjectId;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock
     */
    public function __construct(
        Client $client,
        StateStoreInterface $store,
        ?string $webhookSecret,
        ?string $previousWebhookSecret = null,
        int $toleranceSeconds = Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        ?bool $gatewayIsTest = null,
        string $expectedProjectId = '',
        ?callable $clock = null
    ) {
        $this->client = $client;
        $this->store = $store;
        $this->webhookSecret = ($webhookSecret !== null && $webhookSecret !== '') ? $webhookSecret : null;
        $this->previousWebhookSecret = ($previousWebhookSecret !== null && $previousWebhookSecret !== '') ? $previousWebhookSecret : null;
        $this->toleranceSeconds = $toleranceSeconds;
        $this->gatewayIsTest = $gatewayIsTest ?? $client->isSandbox();
        $this->expectedProjectId = trim($expectedProjectId) !== '' ? trim($expectedProjectId) : $client->getProjectId();
        $this->clock = $clock ?? static fn(): int => time();
    }

    /**
     * Process an incoming webhook HTTP delivery end-to-end.
     *
     * @param array<int|string, mixed> $headers
     * @param array{
     *   onInvoiceSettled?: callable(array<string, mixed>, array<string, mixed>, array<string, mixed>): void,
     *   onInvoiceFailed?: callable(array<string, mixed>, array<string, mixed>, array<string, mixed>): void,
     *   onInvoicePending?: callable(array<string, mixed>, array<string, mixed>): void,
     *   onPaidLate?: callable(array<string, mixed>, ?array<string, mixed>, string): void,
     *   onManualReview?: callable(array<string, mixed>, ?array<string, mixed>, string): void,
     *   onRefundEvent?: callable(array<string, mixed>, ?array<string, mixed>): void,
     *   onEvent?: callable(array<string, mixed>, ?array<string, mixed>): void
     * } $callbacks
     * @return array{
     *   status:int,
     *   headers:array<string, string>,
     *   body:string,
     *   action:string,
     *   event_id:?string,
     *   event_type:?string,
     *   manual_review:bool,
     *   reason:?string
     * }
     */
    public function process(string $method, array $headers, string $rawBody, array $callbacks = []): array
    {
        // 1. Method guard (405 Method Not Allowed)
        if (strtoupper(trim($method)) !== 'POST') {
            return $this->problemResult(WebhookVerifier::problemForFailure(405), 'method_not_allowed');
        }

        // 2. Content-Encoding & Content-Type guard (415 Unsupported Media Type)
        $encodingProblem = WebhookVerifier::validateContentEncoding($headers);
        if ($encodingProblem !== null) {
            return $this->problemResult($encodingProblem, 'unsupported_content_encoding');
        }
        if (!WebhookVerifier::hasValidJsonContentType($headers)) {
            return $this->problemResult(WebhookVerifier::problemForFailure(415), 'unsupported_media_type');
        }

        // 3. Framing & 1 MiB body cap guard (413 / 400)
        $framingProblem = WebhookVerifier::validateRequestFraming($headers);
        if ($framingProblem !== null) {
            return $this->problemResult($framingProblem, 'invalid_framing');
        }
        if (strlen($rawBody) > Constants::MAX_WEBHOOK_BODY_BYTES) {
            return $this->problemResult(WebhookVerifier::problemForFailure(413), 'payload_too_large');
        }

        // 4. Constant-time zero-oracle signature verification (401)
        $now = ($this->clock)();
        $verification = WebhookVerifier::verifyHeaders(
            $rawBody,
            $headers,
            $this->webhookSecret,
            $this->previousWebhookSecret,
            $this->toleranceSeconds,
            $now,
            Constants::MAX_WEBHOOK_BODY_BYTES
        );
        if (!$verification['valid']) {
            if ($verification['reason'] === 'invalid_body') {
                return $this->problemResult(
                    WebhookVerifier::problemForFailure(400, 'invalid_payload', 'Webhook body must be valid UTF-8.'),
                    'invalid_body'
                );
            }

            // Uniform 401 regardless of failure reason or secret configuration (zero oracle)
            return $this->problemResult(WebhookVerifier::problemForFailure(401), 'unauthorized');
        }

        // 5. Strict JSON envelope decoding (400)
        try {
            $event = WebhookVerifier::decodeAndValidateEnvelope($rawBody, [1, 2]);
        } catch (RuntimeException) {
            return $this->problemResult(WebhookVerifier::problemForFailure(400), 'invalid_payload');
        }

        $eventId = (string) $event['event_id'];
        $eventType = (string) $event['event_type'];
        /** @var array<string, mixed> $data */
        $data = $event['data'];

        // Strict boolean data.is_test validation (400 if missing or non-bool)
        if (!array_key_exists('is_test', $data) || !is_bool($data['is_test'])) {
            return $this->problemResult(
                WebhookVerifier::problemForFailure(
                    400,
                    'invalid_payload',
                    'Webhook payload requires a strict boolean data.is_test field.'
                ),
                'invalid_is_test',
                $eventId,
                $eventType
            );
        }

        // Event-type structural validation (400)
        if (str_starts_with($eventType, 'invoice.')) {
            $rawInvId = $data['invoice_id'] ?? null;
            if (!is_string($rawInvId) || trim($rawInvId) === '') {
                return $this->problemResult(
                    WebhookVerifier::problemForFailure(400, 'invalid_payload', 'Invoice webhook requires a valid data.invoice_id.'),
                    'invalid_invoice_id',
                    $eventId,
                    $eventType
                );
            }
            try {
                Client::validatePrefixedInvoiceId($rawInvId);
            } catch (InvalidArgumentException) {
                return $this->problemResult(
                    WebhookVerifier::problemForFailure(400, 'invalid_payload', 'Invoice webhook requires a valid inv_* data.invoice_id.'),
                    'invalid_invoice_id',
                    $eventId,
                    $eventType
                );
            }
        } elseif (str_starts_with($eventType, 'withdrawal.')) {
            $rawWdrId = $data['withdrawal_id'] ?? null;
            if (!is_string($rawWdrId) || trim($rawWdrId) === '') {
                return $this->problemResult(
                    WebhookVerifier::problemForFailure(400, 'invalid_payload', 'Withdrawal webhook requires a valid data.withdrawal_id.'),
                    'invalid_withdrawal_id',
                    $eventId,
                    $eventType
                );
            }
        } elseif (str_starts_with($eventType, 'payment_channel.')) {
            $rawChId = $data['id'] ?? null;
            if (!is_string($rawChId) || trim($rawChId) === '') {
                return $this->problemResult(
                    WebhookVerifier::problemForFailure(400, 'invalid_payload', 'Payment channel webhook requires a valid data.id.'),
                    'invalid_channel_id',
                    $eventId,
                    $eventType
                );
            }
        }

        // 6. Atomic claim-before-dispatch deduplication
        $claim = $this->store->tryClaimEvent($eventId, $now);
        if ($claim === 'processed') {
            return $this->okResult('duplicate', $eventId, $eventType, false, 'already_processed');
        }
        if ($claim === 'in_progress') {
            return $this->problemResult(
                WebhookVerifier::problemForFailure(409),
                'conflict_in_progress',
                $eventId,
                $eventType
            );
        }

        // 7. Dispatch with guaranteed rollback on transient error (500)
        try {
            return $this->dispatchClaimedEvent($event, $now, $callbacks);
        } catch (Throwable) {
            $this->store->releaseEventClaim($eventId);

            return $this->problemResult(
                WebhookVerifier::problemForFailure(500),
                'processing_error',
                $eventId,
                $eventType
            );
        }
    }

    /**
     * @param array<string, mixed> $event
     * @param array<string, callable> $callbacks
     * @return array{
     *   status:int,
     *   headers:array<string, string>,
     *   body:string,
     *   action:string,
     *   event_id:?string,
     *   event_type:?string,
     *   manual_review:bool,
     *   reason:?string
     * }
     */
    private function dispatchClaimedEvent(array $event, int $now, array $callbacks): array
    {
        $eventId = (string) $event['event_id'];
        $eventType = (string) $event['event_type'];
        /** @var array<string, mixed> $data */
        $data = $event['data'];
        /** @var bool $webhookIsTest */
        $webhookIsTest = $data['is_test'];

        if ($eventType === 'invoice.paid_late') {
            return $this->handlePaidLate($event, $now, $callbacks);
        }

        if (isset(Constants::TERMINAL_INVOICE_WEBHOOK_STATUS_MAP[$eventType])) {
            return $this->handleTerminalInvoiceEvent($event, $now, $callbacks);
        }

        if (str_starts_with($eventType, 'invoice.')) {
            return $this->handleNonTerminalInvoiceEvent($event, $now, $callbacks);
        }

        if (str_starts_with($eventType, 'withdrawal.')) {
            return $this->handleWithdrawalEvent($event, $now, $callbacks);
        }

        if ($webhookIsTest !== $this->gatewayIsTest) {
            $note = sprintf(
                'Paymos webhook %s (%s) ignored due to environment mismatch (webhook is_test=%s, gateway is_test=%s).',
                $eventId,
                $eventType,
                $webhookIsTest ? 'true' : 'false',
                $this->gatewayIsTest ? 'true' : 'false'
            );
            $this->invokeCallback($callbacks, 'onManualReview', [$event, null, $note]);
            $this->store->markEventProcessed($eventId, $now);

            return $this->okResult('manual_review', $eventId, $eventType, true, 'cross_environment_mismatch');
        }

        $this->invokeCallback($callbacks, 'onEvent', [$event, null]);
        $this->store->markEventProcessed($eventId, $now);

        return $this->okResult('event_noted', $eventId, $eventType, false, null);
    }

    /**
     * Handle invoice.paid_late strictly WITHOUT reverse-verification GET and WITHOUT reopening order.
     *
     * @param array<string, mixed>    $event
     * @param array<string, callable> $callbacks
     * @return array<string, mixed>
     */
    private function handlePaidLate(array $event, int $now, array $callbacks): array
    {
        $eventId = (string) $event['event_id'];
        $eventType = (string) $event['event_type'];
        /** @var array<string, mixed> $data */
        $data = $event['data'];
        $invoiceId = (string) $data['invoice_id'];
        /** @var bool $webhookIsTest */
        $webhookIsTest = $data['is_test'];

        $order = $this->resolveOrderForInvoiceData($data, $invoiceId);

        if ($this->hasEnvironmentMismatch($webhookIsTest, $order)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'cross_environment_mismatch',
                sprintf(
                    'Paymos late-payment webhook %s for %s flagged for manual review: environment mismatch.',
                    $eventId,
                    $invoiceId
                )
            );
        }

        $note = sprintf(
            'Paymos invoice %s received a late payment (event %s); manual review required and order was not reopened.',
            $invoiceId,
            $eventId
        );

        if ($order !== null) {
            $updated = $order;
            $updated['manual_review'] = true;
            $updated['notes'] = $this->appendUniqueNote($order['notes'] ?? [], $note);
            $updated['updated_at'] = $now;
            $this->store->saveOrderAttempt((string) $order['external_order_id'], $updated);
            $order = $updated;
        }

        $this->invokeCallback($callbacks, 'onPaidLate', [$event, $order, $note]);
        $this->store->markEventProcessed($eventId, $now);

        return $this->okResult('paid_late_noted', $eventId, $eventType, true, 'paid_late');
    }

    /**
     * Handle terminal invoice.* events with mandatory reverse-verification GET /v1/invoices/{id}.
     *
     * @param array<string, mixed>    $event
     * @param array<string, callable> $callbacks
     * @return array<string, mixed>
     */
    private function handleTerminalInvoiceEvent(array $event, int $now, array $callbacks): array
    {
        $eventId = (string) $event['event_id'];
        $eventType = (string) $event['event_type'];
        $expectedStatus = Constants::TERMINAL_INVOICE_WEBHOOK_STATUS_MAP[$eventType];
        /** @var array<string, mixed> $data */
        $data = $event['data'];
        $invoiceId = (string) $data['invoice_id'];
        /** @var bool $webhookIsTest */
        $webhookIsTest = $data['is_test'];

        $webhookOrder = is_array($data['order'] ?? null) ? $data['order'] : [];
        $webhookExternalId = is_string($webhookOrder['external_id'] ?? null) ? trim($webhookOrder['external_id']) : '';
        $webhookAmount = is_string($webhookOrder['amount'] ?? null) ? trim($webhookOrder['amount']) : '';
        $webhookCurrency = is_string($webhookOrder['currency'] ?? null) ? strtoupper(trim($webhookOrder['currency'])) : '';
        $webhookProjectId = is_string($data['project_id'] ?? null) ? trim($data['project_id']) : '';

        $order = $this->resolveOrderForInvoiceData($data, $invoiceId);

        // Fail-closed cross-environment check before upstream lookup (avoids cross-env 404 retry storm)
        if ($this->hasEnvironmentMismatch($webhookIsTest, $order)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'cross_environment_mismatch',
                sprintf(
                    'Paymos webhook %s (%s) for %s blocked: cross-environment mismatch (webhook is_test=%s, gateway is_test=%s).',
                    $eventId,
                    $eventType,
                    $invoiceId,
                    $webhookIsTest ? 'true' : 'false',
                    $this->gatewayIsTest ? 'true' : 'false'
                )
            );
        }

        if ($this->expectedProjectId !== '' && $webhookProjectId !== '' && !hash_equals($this->expectedProjectId, $webhookProjectId)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'project_mismatch',
                sprintf('Paymos webhook %s for %s blocked: project_id mismatch.', $eventId, $invoiceId)
            );
        }

        // Mandatory reverse-verification GET /v1/invoices/{invoice_id}
        try {
            $authoritative = $this->client->getInvoice($invoiceId);
        } catch (PaymosException $e) {
            $httpStatus = $e->getHttpStatus();
            if (in_array($httpStatus, [400, 403, 404, 410], true)) {
                return $this->commitManualReview(
                    $event,
                    $order,
                    $now,
                    $callbacks,
                    'reverse_verify_http_' . $httpStatus,
                    sprintf(
                        'Paymos reverse-verification for %s returned non-transient HTTP %d (%s); flagged for manual review.',
                        $invoiceId,
                        $httpStatus,
                        $e->getErrorCode()
                    )
                );
            }

            // Keep 5xx / 429 / network transport failures retryable (outer catch releases event claim and returns 500)
            throw $e;
        }

        // Verify strict boolean is_test on authoritative GET response
        if (!array_key_exists('is_test', $authoritative) || !is_bool($authoritative['is_test'])) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_invalid_is_test',
                sprintf('Paymos reverse-verification for %s returned missing or non-boolean is_test.', $invoiceId)
            );
        }
        $authIsTest = $authoritative['is_test'];

        if (
            $authIsTest !== $this->gatewayIsTest
            || $authIsTest !== $webhookIsTest
            || ($order !== null && isset($order['is_test']) && is_bool($order['is_test']) && $order['is_test'] !== $authIsTest)
        ) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_environment_mismatch',
                sprintf('Paymos reverse-verification for %s failed: environment is_test mismatch.', $invoiceId)
            );
        }

        $authInvoiceId = is_string($authoritative['invoice_id'] ?? null) ? trim($authoritative['invoice_id']) : '';
        if ($authInvoiceId === '' || !hash_equals($invoiceId, $authInvoiceId)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_invoice_id_mismatch',
                sprintf('Paymos reverse-verification for %s failed: invoice_id mismatch.', $invoiceId)
            );
        }

        $authStatus = is_string($authoritative['status'] ?? null) ? trim($authoritative['status']) : '';
        if (!Constants::isInvoiceStatus($authStatus) || $authStatus !== $expectedStatus) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_status_mismatch',
                sprintf(
                    'Paymos reverse-verification for %s failed: expected status "%s", got "%s".',
                    $invoiceId,
                    $expectedStatus,
                    Redactor::sanitizeForDisplay($authStatus)
                )
            );
        }

        $authProjectId = is_string($authoritative['project_id'] ?? null) ? trim($authoritative['project_id']) : '';
        if ($authProjectId === '') {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_missing_project_id',
                sprintf('Paymos reverse-verification for %s returned missing or empty project_id.', $invoiceId)
            );
        }
        if ($this->expectedProjectId !== '' && !hash_equals($this->expectedProjectId, $authProjectId)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_project_mismatch',
                sprintf('Paymos reverse-verification for %s failed: project_id mismatch.', $invoiceId)
            );
        }
        if ($webhookProjectId !== '' && !hash_equals($webhookProjectId, $authProjectId)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_project_mismatch',
                sprintf('Paymos reverse-verification for %s failed: webhook vs API project_id mismatch.', $invoiceId)
            );
        }

        if (!isset($authoritative['order']) || !is_array($authoritative['order'])) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_missing_order',
                sprintf('Paymos reverse-verification for %s returned missing order payload.', $invoiceId)
            );
        }

        $authOrder = $authoritative['order'];
        $authExternalId = is_string($authOrder['external_id'] ?? null) ? trim($authOrder['external_id']) : '';
        if ($authExternalId === '') {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_missing_external_id',
                sprintf('Paymos reverse-verification for %s returned missing or empty order.external_id.', $invoiceId)
            );
        }

        $authAmount = is_string($authOrder['amount'] ?? null) ? trim($authOrder['amount']) : '';
        if (!Client::isValidPositiveDecimal($authAmount)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_invalid_amount',
                sprintf('Paymos reverse-verification for %s returned missing or non-positive order.amount.', $invoiceId)
            );
        }

        $authCurrency = is_string($authOrder['currency'] ?? null) ? strtoupper(trim($authOrder['currency'])) : '';
        if ($authCurrency === '' || !Constants::isSupportedCurrency($authCurrency)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_unsupported_currency',
                sprintf('Paymos reverse-verification for %s returned missing or unsupported order.currency.', $invoiceId)
            );
        }

        if ($order === null) {
            $order = $this->store->findOrderAttempt($authExternalId);
            if ($order !== null && (!isset($order['is_test']) || !is_bool($order['is_test']) || $order['is_test'] !== $authIsTest || $order['is_test'] !== $this->gatewayIsTest)) {
                return $this->commitManualReview(
                    $event,
                    $order,
                    $now,
                    $callbacks,
                    'cross_environment_mismatch',
                    sprintf('Paymos reverse-verification for %s failed: stored order environment mismatch.', $invoiceId)
                );
            }
        }

        if ($webhookExternalId !== '' && !hash_equals($webhookExternalId, $authExternalId)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_external_id_mismatch',
                sprintf('Paymos reverse-verification for %s failed: external_id mismatch.', $invoiceId)
            );
        }
        if ($webhookAmount !== '' && !Client::decimalStringsEqual($webhookAmount, $authAmount)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_amount_mismatch',
                sprintf('Paymos reverse-verification for %s failed: webhook vs API amount mismatch.', $invoiceId)
            );
        }
        if ($webhookCurrency !== '' && $webhookCurrency !== $authCurrency) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'reverse_verify_currency_mismatch',
                sprintf('Paymos reverse-verification for %s failed: webhook vs API currency mismatch.', $invoiceId)
            );
        }

        if ($order === null) {
            return $this->commitManualReview(
                $event,
                null,
                $now,
                $callbacks,
                'order_not_found',
                sprintf('Paymos webhook %s for %s could not be matched to a local WISECP order.', $eventId, $invoiceId)
            );
        }

        // Verify stored order snapshot invariants against authoritative API invoice
        if (!isset($order['is_test']) || !is_bool($order['is_test']) || $order['is_test'] !== $authIsTest) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'cross_environment_mismatch',
                sprintf('Paymos reverse-verification for %s failed: stored order is_test mismatch.', $invoiceId)
            );
        }

        $storedInvoiceId = (string) ($order['invoice_id'] ?? '');
        if ($storedInvoiceId !== '' && !hash_equals($storedInvoiceId, $invoiceId)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'stored_invoice_mismatch',
                sprintf('Paymos webhook %s invoice_id %s does not match stored invoice_id.', $eventId, $invoiceId)
            );
        }

        $storedProjectId = (string) ($order['project_id'] ?? '');
        if ($storedProjectId !== '' && !hash_equals($storedProjectId, $authProjectId)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'stored_project_mismatch',
                sprintf('Paymos reverse-verification for %s failed: stored project_id mismatch.', $invoiceId)
            );
        }

        $storedExternalId = (string) ($order['external_order_id'] ?? '');
        if ($storedExternalId === '' || !hash_equals($storedExternalId, $authExternalId)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'stored_external_id_mismatch',
                sprintf('Paymos reverse-verification for %s failed: stored external_order_id mismatch.', $invoiceId)
            );
        }

        $storedAmount = (string) ($order['amount'] ?? '');
        if (!Client::isValidPositiveDecimal($storedAmount) || !Client::decimalStringsEqual($storedAmount, $authAmount)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'amount_mismatch',
                sprintf('Paymos reverse-verification for %s failed: amount mismatch.', $invoiceId)
            );
        }

        $storedCurrency = strtoupper((string) ($order['currency'] ?? ''));
        if ($storedCurrency === '' || $storedCurrency !== $authCurrency) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'currency_mismatch',
                sprintf('Paymos reverse-verification for %s failed: currency mismatch.', $invoiceId)
            );
        }

        // Monotonic transition check: terminal statuses never roll back or flip to a conflicting terminal state
        $currentStatus = (string) ($order['status'] ?? 'awaiting_client');
        if (Constants::isTerminalInvoiceStatus($currentStatus)) {
            if ($currentStatus === $authStatus) {
                $this->store->markEventProcessed($eventId, $now);

                return $this->okResult('already_terminal', $eventId, $eventType, false, 'already_in_terminal_status');
            }

            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'terminal_rollback_blocked',
                sprintf(
                    'Paymos webhook %s attempted transition "%s" -> "%s" on terminal invoice %s; blocked.',
                    $eventId,
                    $currentStatus,
                    $authStatus,
                    $invoiceId
                )
            );
        }

        $updatedOrder = $order;
        $updatedOrder['status'] = $authStatus;
        $updatedOrder['updated_at'] = $now;

        if (Constants::isSettledInvoiceStatus($authStatus)) {
            $this->invokeCallback($callbacks, 'onInvoiceSettled', [$event, $authoritative, $updatedOrder]);
            $this->store->saveOrderAttempt($storedExternalId, $updatedOrder);
            $this->store->markEventProcessed($eventId, $now);

            return $this->okResult('settled', $eventId, $eventType, false, null);
        }

        $this->invokeCallback($callbacks, 'onInvoiceFailed', [$event, $authoritative, $updatedOrder]);
        $this->store->saveOrderAttempt($storedExternalId, $updatedOrder);
        $this->store->markEventProcessed($eventId, $now);

        return $this->okResult('failed', $eventId, $eventType, false, $authStatus);
    }

    /**
     * Handle non-terminal invoice.* events (awaiting_payment, confirming, underpaid_waiting).
     *
     * @param array<string, mixed>    $event
     * @param array<string, callable> $callbacks
     * @return array<string, mixed>
     */
    private function handleNonTerminalInvoiceEvent(array $event, int $now, array $callbacks): array
    {
        $eventId = (string) $event['event_id'];
        $eventType = (string) $event['event_type'];
        /** @var array<string, mixed> $data */
        $data = $event['data'];
        $invoiceId = (string) $data['invoice_id'];
        /** @var bool $webhookIsTest */
        $webhookIsTest = $data['is_test'];

        $order = $this->resolveOrderForInvoiceData($data, $invoiceId);

        if ($this->hasEnvironmentMismatch($webhookIsTest, $order)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'cross_environment_mismatch',
                sprintf('Paymos webhook %s (%s) for %s blocked: cross-environment mismatch.', $eventId, $eventType, $invoiceId)
            );
        }

        if ($order !== null) {
            $currentStatus = (string) ($order['status'] ?? 'awaiting_client');
            if (Constants::isTerminalInvoiceStatus($currentStatus)) {
                $this->store->markEventProcessed($eventId, $now);

                return $this->okResult('terminal_preserved', $eventId, $eventType, false, 'terminal_preserved');
            }

            $nextStatus = substr($eventType, strlen('invoice.'));
            if (Constants::isInvoiceStatus($nextStatus)) {
                $updated = $order;
                $updated['status'] = $nextStatus;
                $updated['updated_at'] = $now;
                $this->store->saveOrderAttempt((string) $order['external_order_id'], $updated);
                $order = $updated;
            }
            $this->invokeCallback($callbacks, 'onInvoicePending', [$event, $order]);
        }

        $this->store->markEventProcessed($eventId, $now);

        return $this->okResult('pending_updated', $eventId, $eventType, false, null);
    }

    /**
     * Handle withdrawal.* events (including invoice refunds where data.type === 'refund').
     *
     * @param array<string, mixed>    $event
     * @param array<string, callable> $callbacks
     * @return array<string, mixed>
     */
    private function handleWithdrawalEvent(array $event, int $now, array $callbacks): array
    {
        $eventId = (string) $event['event_id'];
        $eventType = (string) $event['event_type'];
        /** @var array<string, mixed> $data */
        $data = $event['data'];
        /** @var bool $webhookIsTest */
        $webhookIsTest = $data['is_test'];

        $invoiceId = is_string($data['invoice_id'] ?? null) ? trim($data['invoice_id']) : '';
        $externalOrderId = is_string($data['external_order_id'] ?? null) ? trim($data['external_order_id']) : '';
        $withdrawalId = (string) $data['withdrawal_id'];
        $amount = is_string($data['amount'] ?? null) ? trim($data['amount']) : '';
        $currency = is_string($data['currency'] ?? null) ? strtoupper(trim($data['currency'])) : '';
        $isRefund = (($data['type'] ?? null) === 'refund') || $invoiceId !== '';

        $order = null;
        if ($invoiceId !== '') {
            $order = $this->store->findOrderAttemptByInvoiceId($invoiceId);
        }
        if ($order === null && $externalOrderId !== '') {
            $order = $this->store->findOrderAttempt($externalOrderId);
        }

        if ($this->hasEnvironmentMismatch($webhookIsTest, $order)) {
            return $this->commitManualReview(
                $event,
                $order,
                $now,
                $callbacks,
                'cross_environment_mismatch',
                sprintf('Paymos withdrawal webhook %s (%s) blocked: cross-environment mismatch.', $eventId, $withdrawalId)
            );
        }

        if ($isRefund) {
            if ($order !== null) {
                $note = sprintf(
                    'Paymos refund %s (%s) for invoice %s: %s %s (event %s).',
                    $withdrawalId,
                    $eventType,
                    $invoiceId !== '' ? $invoiceId : (string) $order['invoice_id'],
                    $amount !== '' ? $amount : 'n/a',
                    $currency !== '' ? $currency : 'n/a',
                    $eventId
                );
                $updated = $order;
                $updated['notes'] = $this->appendUniqueNote($order['notes'] ?? [], $note);
                $updated['updated_at'] = $now;
                $this->store->saveOrderAttempt((string) $order['external_order_id'], $updated);
                $order = $updated;
            }
            $this->invokeCallback($callbacks, 'onRefundEvent', [$event, $order]);
            $this->store->markEventProcessed($eventId, $now);

            return $this->okResult('refund_noted', $eventId, $eventType, false, null);
        }

        $this->invokeCallback($callbacks, 'onEvent', [$event, $order]);
        $this->store->markEventProcessed($eventId, $now);

        return $this->okResult('withdrawal_noted', $eventId, $eventType, false, null);
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>|null
     */
    private function resolveOrderForInvoiceData(array $data, string $invoiceId): ?array
    {
        $orderField = is_array($data['order'] ?? null) ? $data['order'] : [];
        $externalId = is_string($orderField['external_id'] ?? null) ? trim($orderField['external_id']) : '';

        if ($externalId !== '') {
            $found = $this->store->findOrderAttempt($externalId);
            if ($found !== null) {
                return $found;
            }
        }

        return $this->store->findOrderAttemptByInvoiceId($invoiceId);
    }

    /**
     * @param array<string, mixed>|null $order
     */
    private function hasEnvironmentMismatch(bool $webhookIsTest, ?array $order): bool
    {
        if ($webhookIsTest !== $this->gatewayIsTest) {
            return true;
        }
        if ($order !== null) {
            if (!isset($order['is_test']) || !is_bool($order['is_test'])) {
                return true;
            }
            if ($order['is_test'] !== $webhookIsTest || $order['is_test'] !== $this->gatewayIsTest) {
                return true;
            }
        }

        return false;
    }

    /**
     * Flag manual_review, append an idempotent sanitized note, commit event_id dedup,
     * and return HTTP 200 OK to prevent upstream retry storms.
     *
     * @param array<string, mixed>      $event
     * @param array<string, mixed>|null $order
     * @param array<string, callable>   $callbacks
     * @return array<string, mixed>
     */
    private function commitManualReview(
        array $event,
        ?array $order,
        int $now,
        array $callbacks,
        string $reason,
        string $note
    ): array {
        $eventId = (string) $event['event_id'];
        $eventType = (string) $event['event_type'];
        $safeNote = Redactor::sanitizeForDisplay($note);

        if ($order !== null && isset($order['external_order_id'])) {
            $updated = $order;
            $updated['manual_review'] = true;
            $updated['notes'] = $this->appendUniqueNote($order['notes'] ?? [], $safeNote);
            $updated['updated_at'] = $now;
            $this->store->saveOrderAttempt((string) $order['external_order_id'], $updated);
            $order = $updated;
        }

        $this->invokeCallback($callbacks, 'onManualReview', [$event, $order, $safeNote]);
        $this->store->markEventProcessed($eventId, $now);

        return $this->okResult('manual_review', $eventId, $eventType, true, $reason);
    }

    /**
     * @param mixed $existingNotes
     * @return list<string>
     */
    private function appendUniqueNote(mixed $existingNotes, string $note): array
    {
        $notes = [];
        if (is_array($existingNotes)) {
            foreach ($existingNotes as $item) {
                if (is_string($item) && $item !== '' && !in_array($item, $notes, true)) {
                    $notes[] = $item;
                }
            }
        }
        if ($note !== '' && !in_array($note, $notes, true)) {
            $notes[] = $note;
        }

        return $notes;
    }

    /**
     * @param array<string, callable> $callbacks
     * @param list<mixed>             $args
     */
    private function invokeCallback(array $callbacks, string $key, array $args): void
    {
        if (isset($callbacks[$key]) && is_callable($callbacks[$key])) {
            ($callbacks[$key])(...$args);
        }
    }

    /**
     * @return array{
     *   status:int,
     *   headers:array<string, string>,
     *   body:string,
     *   action:string,
     *   event_id:?string,
     *   event_type:?string,
     *   manual_review:bool,
     *   reason:?string
     * }
     */
    private function problemResult(
        ProblemDetails $problem,
        string $action,
        ?string $eventId = null,
        ?string $eventType = null
    ): array {
        $resp = $problem->toHttpResponse();

        return [
            'status'        => $resp['status'],
            'headers'       => $resp['headers'],
            'body'          => $resp['body'],
            'action'        => $action,
            'event_id'      => $eventId,
            'event_type'    => $eventType,
            'manual_review' => false,
            'reason'        => $problem->getCode(),
        ];
    }

    /**
     * @return array{
     *   status:int,
     *   headers:array<string, string>,
     *   body:string,
     *   action:string,
     *   event_id:?string,
     *   event_type:?string,
     *   manual_review:bool,
     *   reason:?string
     * }
     */
    private function okResult(
        string $action,
        string $eventId,
        string $eventType,
        bool $manualReview,
        ?string $reason
    ): array {
        $payload = [
            'ok'            => true,
            'action'        => $action,
            'event_id'      => $eventId,
            'event_type'    => $eventType,
            'manual_review' => $manualReview,
        ];
        if ($reason !== null) {
            $payload['reason'] = $reason;
        }

        return [
            'status'        => 200,
            'headers'       => [
                'Content-Type'           => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control'          => 'no-store',
            ],
            'body'          => json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'action'        => $action,
            'event_id'      => $eventId,
            'event_type'    => $eventType,
            'manual_review' => $manualReview,
            'reason'        => $reason,
        ];
    }
}

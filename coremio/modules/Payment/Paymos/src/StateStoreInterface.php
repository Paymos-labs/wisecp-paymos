<?php

/**
 * Paymos Payments for WISECP v5 — Persistent State Store Contract.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp;

/**
 * Atomic persistence contract for webhook event deduplication claims and
 * order/invoice snapshots (including environment is_test, project_id, amount,
 * currency, status, manual_review flag, and idempotent notes).
 */
interface StateStoreInterface
{
    /**
     * Atomically claim an incoming webhook event_id prior to dispatch.
     *
     * @return 'claimed'|'in_progress'|'processed'
     */
    public function tryClaimEvent(string $eventId, int $now): string;

    /**
     * Mark a previously claimed webhook event_id as permanently processed.
     */
    public function markEventProcessed(string $eventId, int $now): void;

    /**
     * Roll back an in_progress event claim after a transient processing error.
     * Must never remove an already processed event_id.
     */
    public function releaseEventClaim(string $eventId): void;

    /**
     * Persist or update an order payment attempt snapshot keyed by external_order_id.
     *
     * @param array<string, mixed> $record
     */
    public function saveOrderAttempt(string $externalOrderId, array $record): void;

    /**
     * Look up an order payment attempt by external_order_id.
     *
     * @return array<string, mixed>|null
     */
    public function findOrderAttempt(string $externalOrderId): ?array;

    /**
     * Look up an order payment attempt by Paymos invoice_id.
     *
     * @return array<string, mixed>|null
     */
    public function findOrderAttemptByInvoiceId(string $invoiceId): ?array;
}

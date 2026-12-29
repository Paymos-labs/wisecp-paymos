<?php

/**
 * Paymos Payments for WISECP v5 — Atomic flock()-Backed File State Store.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

/**
 * Atomic JSON file-backed implementation of StateStoreInterface using
 * fopen(..., 'c+') + flock(LOCK_EX) inside a private 0700 directory with 0600 file mode.
 */
final class FileStateStore implements StateStoreInterface
{
    private string $filePath;
    private int $staleLockSeconds;

    /** @var callable(string): bool */
    private $symlinkChecker;

    /**
     * @param callable(string): bool|null $symlinkChecker Optional override for deterministic symlink tests (defaults to is_link).
     * @throws InvalidArgumentException
     */
    public function __construct(string $filePath, int $staleLockSeconds = 300, ?callable $symlinkChecker = null)
    {
        $cleanPath = trim($filePath);
        if ($cleanPath === '' || Redactor::containsControlChar($cleanPath)) {
            throw new InvalidArgumentException('State store file path must be a non-empty valid path.');
        }
        $this->filePath = $cleanPath;
        $this->staleLockSeconds = max(1, min(86400, $staleLockSeconds));
        $this->symlinkChecker = $symlinkChecker ?? static fn(string $path): bool => is_link($path);
    }

    public function getFilePath(): string
    {
        return $this->filePath;
    }

    /**
     * @return 'claimed'|'in_progress'|'processed'
     */
    public function tryClaimEvent(string $eventId, int $now): string
    {
        return $this->withExclusiveLock(function (array &$state) use ($eventId, $now): string {
            $existing = $state['events'][$eventId] ?? null;
            if (is_array($existing)) {
                $status = (string) ($existing['status'] ?? '');
                if ($status === 'processed') {
                    return 'processed';
                }
                if ($status === 'in_progress') {
                    $updatedAt = (int) ($existing['updated_at'] ?? 0);
                    if (($now - $updatedAt) < $this->staleLockSeconds) {
                        return 'in_progress';
                    }
                }
            }

            $state['events'][$eventId] = [
                'status'     => 'in_progress',
                'updated_at' => $now,
            ];

            return 'claimed';
        }, true);
    }

    public function markEventProcessed(string $eventId, int $now): void
    {
        $this->withExclusiveLock(static function (array &$state) use ($eventId, $now): void {
            $state['events'][$eventId] = [
                'status'     => 'processed',
                'updated_at' => $now,
            ];
        }, true);
    }

    public function releaseEventClaim(string $eventId): void
    {
        $this->withExclusiveLock(static function (array &$state) use ($eventId): void {
            $existing = $state['events'][$eventId] ?? null;
            if (is_array($existing) && ($existing['status'] ?? '') === 'in_progress') {
                unset($state['events'][$eventId]);
            }
        }, true);
    }

    /**
     * @param array<string, mixed> $record
     */
    public function saveOrderAttempt(string $externalOrderId, array $record): void
    {
        $cleanKey = trim($externalOrderId);
        if ($cleanKey === '') {
            throw new InvalidArgumentException('external_order_id is required to save an order attempt.');
        }

        $this->withExclusiveLock(static function (array &$state) use ($cleanKey, $record): void {
            $existing = isset($state['orders'][$cleanKey]) && is_array($state['orders'][$cleanKey])
                ? $state['orders'][$cleanKey]
                : [];

            $mergedNotes = [];
            foreach ([$existing['notes'] ?? [], $record['notes'] ?? []] as $noteList) {
                if (!is_array($noteList)) {
                    continue;
                }
                foreach ($noteList as $note) {
                    if (is_string($note) && $note !== '' && !in_array($note, $mergedNotes, true)) {
                        $mergedNotes[] = $note;
                    }
                }
            }

            $merged = array_merge($existing, $record);
            $merged['external_order_id'] = $cleanKey;
            $merged['order_id'] = $merged['order_id'] ?? $cleanKey;
            $merged['invoice_id'] = isset($merged['invoice_id']) ? (string) $merged['invoice_id'] : '';
            $merged['is_test'] = isset($merged['is_test']) && is_bool($merged['is_test'])
                ? $merged['is_test']
                : (bool) ($existing['is_test'] ?? false);
            $merged['project_id'] = isset($merged['project_id']) ? (string) $merged['project_id'] : '';
            $merged['amount'] = isset($merged['amount']) ? (string) $merged['amount'] : '';
            $merged['currency'] = isset($merged['currency']) ? strtoupper((string) $merged['currency']) : '';
            $merged['status'] = isset($merged['status']) ? (string) $merged['status'] : 'awaiting_client';
            $merged['manual_review'] = (bool) ($merged['manual_review'] ?? false);
            $merged['notes'] = $mergedNotes;

            $state['orders'][$cleanKey] = $merged;
        }, true);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findOrderAttempt(string $externalOrderId): ?array
    {
        $cleanKey = trim($externalOrderId);
        if ($cleanKey === '') {
            return null;
        }

        return $this->withExclusiveLock(static function (array &$state) use ($cleanKey): ?array {
            $found = $state['orders'][$cleanKey] ?? null;

            return is_array($found) ? $found : null;
        }, false);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findOrderAttemptByInvoiceId(string $invoiceId): ?array
    {
        $cleanId = trim($invoiceId);
        if ($cleanId === '') {
            return null;
        }

        return $this->withExclusiveLock(static function (array &$state) use ($cleanId): ?array {
            foreach ($state['orders'] as $record) {
                if (is_array($record) && isset($record['invoice_id']) && hash_equals((string) $record['invoice_id'], $cleanId)) {
                    return $record;
                }
            }

            return null;
        }, false);
    }

    private function assertSafePath(string $filePath): void
    {
        $dir = dirname($filePath);
        clearstatcache(true, $dir);
        clearstatcache(true, $filePath);

        if (($this->symlinkChecker)($dir)) {
            throw new RuntimeException('State store directory must not be a symbolic link.');
        }
        if (($this->symlinkChecker)($filePath)) {
            throw new RuntimeException('State store file path must not be a symbolic link.');
        }
        if (is_dir($filePath)) {
            throw new RuntimeException('State store file path must not point to a directory.');
        }
    }

    /**
     * @template T
     * @param callable(array{events:array<string, array<string, mixed>>, orders:array<string, array<string, mixed>>}): T $callback
     * @return T
     */
    private function withExclusiveLock(callable $callback, bool $persist): mixed
    {
        $this->assertSafePath($this->filePath);

        $dir = dirname($this->filePath);
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Unable to create state store directory.');
        }

        $this->assertSafePath($this->filePath);

        $fh = @fopen($this->filePath, 'c+');
        if ($fh === false) {
            throw new RuntimeException('Unable to open state store file.');
        }

        clearstatcache(true, $this->filePath);
        if (($this->symlinkChecker)($this->filePath)) {
            fclose($fh);
            throw new RuntimeException('State store file path must not be a symbolic link.');
        }

        @chmod($this->filePath, 0600);

        if (!flock($fh, LOCK_EX)) {
            fclose($fh);
            throw new RuntimeException('Unable to acquire exclusive file lock on state store.');
        }

        try {
            rewind($fh);
            $raw = stream_get_contents($fh);
            $state = ['events' => [], 'orders' => []];

            if (is_string($raw) && trim($raw) !== '') {
                try {
                    $decoded = json_decode($raw, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
                    if (is_array($decoded)) {
                        $state['events'] = isset($decoded['events']) && is_array($decoded['events']) ? $decoded['events'] : [];
                        $state['orders'] = isset($decoded['orders']) && is_array($decoded['orders']) ? $decoded['orders'] : [];
                    }
                } catch (JsonException) {
                    throw new RuntimeException('State store JSON file is corrupted.');
                }
            }

            $result = $callback($state);

            if ($persist) {
                $encoded = json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                rewind($fh);
                if (!ftruncate($fh, 0)) {
                    throw new RuntimeException('Unable to truncate state store file.');
                }
                $written = fwrite($fh, $encoded);
                if ($written === false || $written !== strlen($encoded)) {
                    throw new RuntimeException('Failed to write full state store payload.');
                }
                fflush($fh);
            }

            return $result;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }
}

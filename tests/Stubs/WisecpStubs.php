<?php

/**
 * Deterministic WISECP v5 Platform Stubs for Standalone & PHPUnit Testing.
 *
 * @package Paymos\Wisecp\Tests
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

if (!class_exists('PaymentGatewayModule', false)) {
    abstract class PaymentGatewayModule
    {
        public $name = '';
        public $config = [];
        public $lang = [];
        public $checkout = [];
        public $clientInfo = [];
        public $links = [];

        public function __construct()
        {
        }

        /**
         * @param array<string, mixed> $checkout
         */
        public function set_checkout(array $checkout): void
        {
            $this->checkout = $checkout;
        }

        /**
         * @return array<string, mixed>
         */
        public function get_checkout(): array
        {
            return is_array($this->checkout) ? $this->checkout : [];
        }
    }
}

if (!class_exists('Config', false)) {
    final class Config
    {
        /** @var array<string, mixed> */
        private static array $values = [];

        public static function reset(): void
        {
            self::$values = [];
        }

        public static function set(string $path, mixed $value): void
        {
            self::$values[$path] = $value;
        }

        public static function get(string $path): mixed
        {
            return self::$values[$path] ?? null;
        }
    }
}

if (!class_exists('Admin', false)) {
    final class Admin
    {
        public static mixed $user = null;

        public static function reset(): void
        {
            self::$user = null;
        }
    }
}

if (!class_exists('UserManager', false)) {
    final class UserManager
    {
        public static bool $adminLoggedIn = false;

        public static function reset(): void
        {
            self::$adminLoggedIn = false;
        }

        public static function LoginCheck(string $type = 'user'): bool
        {
            return $type === 'admin' && self::$adminLoggedIn;
        }
    }
}

if (!class_exists('Transactions', false)) {
    final class Transactions
    {
        /** @var array<string, array<string, mixed>> */
        public static array $records = [];

        /** @var list<array{order_id: int|string, data: array<string, mixed>}> */
        public static array $successfulCalls = [];

        /** @var list<array{order_id: int|string, data: array<string, mixed>}> */
        public static array $failedCalls = [];

        /** @var list<array{order_id: int|string, data: array<string, mixed>}> */
        public static array $refundedCalls = [];

        /** @var list<array{order_id: int|string, note: string}> */
        public static array $notes = [];

        public static function reset(): void
        {
            self::$records = [];
            self::$successfulCalls = [];
            self::$failedCalls = [];
            self::$refundedCalls = [];
            self::$notes = [];
        }

        /**
         * @param array<string, mixed> $record
         */
        public static function put(int|string $orderId, array $record): void
        {
            $key = (string) $orderId;
            $record['id'] = $key;
            self::$records[$key] = $record;
        }

        /**
         * @return array<string, mixed>|null
         */
        public static function find(int|string $orderId): ?array
        {
            return self::$records[(string) $orderId] ?? null;
        }

        /**
         * @param array<string, mixed> $data
         */
        public static function successful(int|string $orderId, array $data = []): bool
        {
            self::$successfulCalls[] = [
                'order_id' => $orderId,
                'data'     => $data,
            ];

            $key = (string) $orderId;
            if (isset(self::$records[$key])) {
                self::$records[$key]['status'] = 'paid';
                self::$records[$key]['is_paid'] = true;
                if (isset($data['transaction_id']) && is_string($data['transaction_id'])) {
                    self::$records[$key]['transaction_id'] = $data['transaction_id'];
                    $existingIds = isset(self::$records[$key]['transaction_ids']) && is_array(self::$records[$key]['transaction_ids'])
                        ? self::$records[$key]['transaction_ids']
                        : [];
                    $existingIds[] = $data['transaction_id'];
                    self::$records[$key]['transaction_ids'] = array_values(array_unique($existingIds));
                }
            }

            return true;
        }

        /**
         * @param array<string, mixed> $data
         */
        public static function failed(int|string $orderId, array $data = []): bool
        {
            self::$failedCalls[] = [
                'order_id' => $orderId,
                'data'     => $data,
            ];

            return true;
        }

        /**
         * @param array<string, mixed> $data
         */
        public static function refunded(int|string $orderId, array $data = []): bool
        {
            self::$refundedCalls[] = [
                'order_id' => $orderId,
                'data'     => $data,
            ];

            $key = (string) $orderId;
            if (isset(self::$records[$key])) {
                self::$records[$key]['status'] = 'refunded';
                self::$records[$key]['is_refunded'] = true;
            }

            return true;
        }

        public static function addNote(int|string $orderId, string $note): bool
        {
            self::$notes[] = [
                'order_id' => $orderId,
                'note'     => $note,
            ];

            return true;
        }
    }
}

if (!class_exists('Money', false)) {
    final class Money
    {
        /** @var array<int, array{id: int, code: string}> */
        private const CURRENCIES = [
            1 => ['id' => 1, 'code' => 'USD'],
            2 => ['id' => 2, 'code' => 'EUR'],
            3 => ['id' => 3, 'code' => 'TRY'],
            4 => ['id' => 4, 'code' => 'JPY'],
            5 => ['id' => 5, 'code' => 'KWD'],
        ];

        /**
         * @return array{id: int, code: string}|null
         */
        public static function Currency(int $cid): ?array
        {
            return self::CURRENCIES[$cid] ?? null;
        }
    }
}

if (!class_exists('Utility', false)) {
    final class Utility
    {
        /**
         * @param array<string, mixed> $data
         */
        public static function jencode(array $data): string
        {
            return json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }

        /**
         * @param array<string, mixed> $data
         * @param array<string, mixed> $opts
         */
        public static function array_export(array $data, array $opts = []): string
        {
            return var_export($data, true);
        }
    }
}

if (!class_exists('FileManager', false)) {
    final class FileManager
    {
        /** @var array<string, string> */
        public static array $writtenFiles = [];

        public static function reset(): void
        {
            self::$writtenFiles = [];
        }

        public static function file_write(string $path, string $content): bool
        {
            self::$writtenFiles[$path] = $content;

            return true;
        }
    }
}

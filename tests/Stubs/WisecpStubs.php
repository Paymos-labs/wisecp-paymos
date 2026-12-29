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

if (!class_exists('Transactions', false)) {
    final class Transactions
    {
        /** @var list<array{order_id:int|string, data:array<string, mixed>}> */
        public static array $successfulCalls = [];

        /** @var list<array{order_id:int|string, data:array<string, mixed>}> */
        public static array $failedCalls = [];

        /** @var list<array{order_id:int|string, note:string}> */
        public static array $notes = [];

        public static function reset(): void
        {
            self::$successfulCalls = [];
            self::$failedCalls = [];
            self::$notes = [];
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
        /** @var array<int, array{id:int, code:string}> */
        private const CURRENCIES = [
            1 => ['id' => 1, 'code' => 'USD'],
            2 => ['id' => 2, 'code' => 'EUR'],
            3 => ['id' => 3, 'code' => 'TRY'],
            4 => ['id' => 4, 'code' => 'JPY'],
            5 => ['id' => 5, 'code' => 'KWD'],
        ];

        /**
         * @return array{id:int, code:string}|null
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

<?php

/**
 * Paymos Payments for WISECP v5 — PHPUnit & Standalone Test Bootstrap.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace {
    $vendorAutoload = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';
    if (is_file($vendorAutoload)) {
        require_once $vendorAutoload;
    }

    spl_autoload_register(static function (string $class): void {
        $testPrefix = 'Paymos\\Wisecp\\Tests\\';
        if (str_starts_with($class, $testPrefix)) {
            $relative = substr($class, strlen($testPrefix));
            $path = __DIR__ . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
            if (is_file($path)) {
                require_once $path;
            }

            return;
        }

        $srcPrefix = 'Paymos\\Wisecp\\';
        if (str_starts_with($class, $srcPrefix)) {
            $relative = substr($class, strlen($srcPrefix));
            $path = dirname(__DIR__)
                . DIRECTORY_SEPARATOR . 'coremio'
                . DIRECTORY_SEPARATOR . 'modules'
                . DIRECTORY_SEPARATOR . 'Payment'
                . DIRECTORY_SEPARATOR . 'Paymos'
                . DIRECTORY_SEPARATOR . 'src'
                . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
            if (is_file($path)) {
                require_once $path;
            }
        }
    });

    require_once __DIR__ . DIRECTORY_SEPARATOR . 'Stubs' . DIRECTORY_SEPARATOR . 'WisecpStubs.php';
    require_once dirname(__DIR__)
        . DIRECTORY_SEPARATOR . 'coremio'
        . DIRECTORY_SEPARATOR . 'modules'
        . DIRECTORY_SEPARATOR . 'Payment'
        . DIRECTORY_SEPARATOR . 'Paymos'
        . DIRECTORY_SEPARATOR . 'Paymos.php';
    require_once dirname(__DIR__)
        . DIRECTORY_SEPARATOR . 'coremio'
        . DIRECTORY_SEPARATOR . 'modules'
        . DIRECTORY_SEPARATOR . 'Payment'
        . DIRECTORY_SEPARATOR . 'Paymos'
        . DIRECTORY_SEPARATOR . 'controllers'
        . DIRECTORY_SEPARATOR . 'settings.php';
}

// Lightweight PHPUnit\Framework\TestCase polyfill loaded ONLY when running
// tests/run.php offline without vendor/phpunit installed.
namespace PHPUnit\Framework {
    if (!class_exists(AssertionFailedError::class)) {
        class AssertionFailedError extends \RuntimeException
        {
        }
    }

    if (!class_exists(TestCase::class)) {
        abstract class TestCase
        {
            private ?string $expectedExceptionClass = null;

            public function __construct(string $name = '')
            {
            }

            public static function setUpBeforeClass(): void
            {
            }

            public static function tearDownAfterClass(): void
            {
            }

            protected function setUp(): void
            {
            }

            protected function tearDown(): void
            {
            }

            public function runTestMethod(string $method): void
            {
                $this->expectedExceptionClass = null;
                $this->setUp();
                try {
                    $this->{$method}();
                    if ($this->expectedExceptionClass !== null) {
                        throw new AssertionFailedError(
                            'Failed asserting that exception of type "' . $this->expectedExceptionClass . '" was thrown.'
                        );
                    }
                } catch (\Throwable $e) {
                    if ($this->expectedExceptionClass !== null && $e instanceof $this->expectedExceptionClass) {
                        return;
                    }
                    throw $e;
                } finally {
                    $this->tearDown();
                }
            }

            protected function expectException(string $exceptionClass): void
            {
                $this->expectedExceptionClass = $exceptionClass;
            }

            public static function assertSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected !== $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that ' . var_export($actual, true) . ' is identical to ' . var_export($expected, true)
                    );
                }
            }

            public static function assertNotSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected === $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that two values are not identical.'
                    );
                }
            }

            public static function assertEquals(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected != $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that ' . var_export($actual, true) . ' equals ' . var_export($expected, true)
                    );
                }
            }

            public static function assertTrue(mixed $condition, string $message = ''): void
            {
                if ($condition !== true) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that condition is true.');
                }
            }

            public static function assertFalse(mixed $condition, string $message = ''): void
            {
                if ($condition !== false) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that condition is false.');
                }
            }

            public static function assertNull(mixed $actual, string $message = ''): void
            {
                if ($actual !== null) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is null.');
                }
            }

            public static function assertNotNull(mixed $actual, string $message = ''): void
            {
                if ($actual === null) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is not null.');
                }
            }

            public static function assertIsString(mixed $actual, string $message = ''): void
            {
                if (!is_string($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is a string.');
                }
            }

            public static function assertIsArray(mixed $actual, string $message = ''): void
            {
                if (!is_array($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is an array.');
                }
            }

            public static function assertIsInt(mixed $actual, string $message = ''): void
            {
                if (!is_int($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is an int.');
                }
            }

            public static function assertCount(int $expectedCount, \Countable|iterable $haystack, string $message = ''): void
            {
                $count = is_array($haystack) || $haystack instanceof \Countable
                    ? count($haystack)
                    : iterator_count($haystack);
                if ($count !== $expectedCount) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that actual size {$count} matches expected size {$expectedCount}."
                    );
                }
            }

            public static function assertArrayHasKey(int|string $key, array $array, string $message = ''): void
            {
                if (!array_key_exists($key, $array)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that array has key '{$key}'."
                    );
                }
            }

            public static function assertArrayNotHasKey(int|string $key, array $array, string $message = ''): void
            {
                if (array_key_exists($key, $array)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that array does not have key '{$key}'."
                    );
                }
            }

            public static function assertContains(mixed $needle, iterable $haystack, string $message = ''): void
            {
                foreach ($haystack as $item) {
                    if ($item === $needle) {
                        return;
                    }
                }
                throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that haystack contains needle.');
            }

            public static function assertNotContains(mixed $needle, iterable $haystack, string $message = ''): void
            {
                foreach ($haystack as $item) {
                    if ($item === $needle) {
                        throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that haystack does not contain needle.');
                    }
                }
            }

            public static function assertStringContainsString(string $needle, string $haystack, string $message = ''): void
            {
                if (!str_contains($haystack, $needle)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that string contains '{$needle}'."
                    );
                }
            }

            public static function assertStringStartsWith(string $prefix, string $string, string $message = ''): void
            {
                if (!str_starts_with($string, $prefix)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that '{$string}' starts with '{$prefix}'."
                    );
                }
            }

            public static function assertStringNotContainsString(string $needle, string $haystack, string $message = ''): void
            {
                if (str_contains($haystack, $needle)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that string does not contain '{$needle}'."
                    );
                }
            }

            public static function assertMatchesRegularExpression(string $pattern, string $string, string $message = ''): void
            {
                if (preg_match($pattern, $string) !== 1) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that '{$string}' matches pattern '{$pattern}'."
                    );
                }
            }

            public static function assertLessThan(mixed $expected, mixed $actual, string $message = ''): void
            {
                if (!($actual < $expected)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is less than expected.');
                }
            }

            public static function assertGreaterThan(mixed $expected, mixed $actual, string $message = ''): void
            {
                if (!($actual > $expected)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is greater than expected.');
                }
            }

            public static function fail(string $message = ''): never
            {
                throw new AssertionFailedError($message !== '' ? $message : 'Test failed.');
            }
        }
    }
}

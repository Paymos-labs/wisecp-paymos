<?php

/**
 * Standalone zero-dependency test runner for Paymos WISECP v5 payment gateway plugin.
 * Executes every PHPUnit-compatible tests/*Test.php suite without requiring Composer.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'bootstrap.php';

$testFiles = glob(__DIR__ . DIRECTORY_SEPARATOR . '*Test.php') ?: [];
sort($testFiles);

$passed = 0;
$failed = 0;

foreach ($testFiles as $file) {
    require_once $file;
    $className = 'Paymos\\Wisecp\\Tests\\' . basename($file, '.php');
    if (!class_exists($className)) {
        fwrite(STDERR, "FAIL: Expected test class {$className} in {$file}\n");
        $failed++;
        continue;
    }

    $ref = new ReflectionClass($className);
    $className::setUpBeforeClass();

    try {
        foreach ($ref->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
            if (!str_starts_with($method->getName(), 'test') || $method->getDeclaringClass()->getName() !== $className) {
                continue;
            }

            $label = $ref->getShortName() . '::' . $method->getName();
            try {
                $ctor = $ref->getConstructor();
                $instance = ($ctor !== null && $ctor->getNumberOfParameters() >= 1)
                    ? $ref->newInstance($method->getName())
                    : $ref->newInstance();
                if (method_exists($instance, 'runTestMethod')) {
                    $instance->runTestMethod($method->getName());
                } else {
                    $instance->{$method->getName()}();
                }
                $passed++;
                echo "PASS {$label}\n";
            } catch (\Throwable $e) {
                $failed++;
                fwrite(STDERR, "FAIL {$label}: {$e->getMessage()}\n");
                fwrite(STDERR, "     at {$e->getFile()}:{$e->getLine()}\n");
            }
        }
    } finally {
        $className::tearDownAfterClass();
    }
}

echo "\nSummary: {$passed} passed, {$failed} failed (" . ($passed + $failed) . " total)\n";
exit($failed === 0 ? 0 : 1);

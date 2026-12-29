#!/usr/bin/env php
<?php

/**
 * Deterministic WISECP v5 release packager for Paymos.
 *
 * Builds dist/Paymos-WISECP-<version>.zip containing the runtime WISECP module
 * tree under coremio/modules/Payment/Paymos/ plus top-level documentation
 * (README.md, CHANGELOG.md, LICENSE, SECURITY.md) and strictly excluding
 * tests/, vendor/, .github/, scripts/, dist/, composer.json, and phpunit.xml.dist.
 *
 * Uses a deterministic pure-PHP PKZIP 2.0 writer (native zlib gzdeflate + crc32)
 * so reproducible archives can be built with or without ext-zip installed.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp\Build;

use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

/**
 * Collect the exact sorted list of runtime directories and files to package.
 *
 * @return array{dirs: list<string>, files: list<array{archivePath: string, sourcePath: string}>}
 */
function collectRuntimeEntries(string $rootDir): array
{
    $rootFiles = [
        'LICENSE',
        'README.md',
        'CHANGELOG.md',
        'SECURITY.md',
    ];

    $moduleRel = 'coremio/modules/Payment/Paymos';
    $modulePath = $rootDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $moduleRel);
    if (!is_dir($modulePath)) {
        throw new RuntimeException('Missing required WISECP module directory: ' . $moduleRel);
    }

    $dirs = [
        'coremio/',
        'coremio/modules/',
        'coremio/modules/Payment/',
        $moduleRel . '/',
    ];
    $files = [];

    foreach ($rootFiles as $file) {
        $fullPath = $rootDir . DIRECTORY_SEPARATOR . $file;
        if (!is_file($fullPath)) {
            throw new RuntimeException('Missing required plugin runtime file: ' . $file);
        }
        $files[] = [
            'archivePath' => $file,
            'sourcePath'  => $fullPath,
        ];
    }

    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($modulePath, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );

    /** @var SplFileInfo $entry */
    foreach ($iterator as $entry) {
        $rel = substr($entry->getPathname(), strlen($rootDir) + 1);
        $posixRel = str_replace('\\', '/', $rel);
        if ($posixRel === $moduleRel . '/storage' || str_starts_with($posixRel, $moduleRel . '/storage/')) {
            continue;
        }
        if ($entry->isDir()) {
            $dirs[] = rtrim($posixRel, '/') . '/';
        } elseif ($entry->isFile() && str_ends_with($entry->getFilename(), '.php')) {
            $files[] = [
                'archivePath' => $posixRel,
                'sourcePath'  => $entry->getPathname(),
            ];
        }
    }

    $dirs = array_values(array_unique($dirs));
    sort($dirs, SORT_STRING);

    usort(
        $files,
        static fn(array $a, array $b): int => strcmp($a['archivePath'], $b['archivePath'])
    );

    return [
        'dirs'  => $dirs,
        'files' => $files,
    ];
}

/**
 * Write a deterministic PKZIP 2.0 archive with fixed DOS timestamp (2026-01-01 00:00:00).
 *
 * @param list<string>                                         $dirs
 * @param list<array{archivePath: string, sourcePath: string}> $files
 */
function writeDeterministicZip(string $outputPath, array $dirs, array $files): void
{
    $outDir = dirname($outputPath);
    if (!is_dir($outDir) && !mkdir($outDir, 0775, true) && !is_dir($outDir)) {
        throw new RuntimeException('Unable to create output directory: ' . $outDir);
    }

    $dosTime = 0x0000;
    $dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;
    $gpFlags = 0x0800; // UTF-8 filename flag

    $localData = '';
    $centralDirectory = '';
    $entryCount = 0;

    foreach ($dirs as $dirName) {
        $offset = strlen($localData);
        $nameLen = strlen($dirName);

        $localData .= pack(
            'VvvvvvVVVvv',
            0x04034b50,
            20,
            $gpFlags,
            0,
            $dosTime,
            $dosDate,
            0,
            0,
            0,
            $nameLen,
            0
        ) . $dirName;

        $extAttr = (0040755 << 16) | 0x10;
        $centralDirectory .= pack(
            'VvvvvvvVVVvvvvvVV',
            0x02014b50,
            0x0314,
            20,
            $gpFlags,
            0,
            $dosTime,
            $dosDate,
            0,
            0,
            0,
            $nameLen,
            0,
            0,
            0,
            0,
            $extAttr,
            $offset
        ) . $dirName;

        $entryCount++;
    }

    foreach ($files as $file) {
        $raw = file_get_contents($file['sourcePath']);
        if ($raw === false) {
            throw new RuntimeException('Unable to read source file: ' . $file['sourcePath']);
        }

        // Normalize CRLF to LF for cross-OS determinism.
        $content = str_replace("\r\n", "\n", $raw);
        $uncompressedSize = strlen($content);
        $crc = crc32($content) & 0xFFFFFFFF;

        $method = 8; // Deflate
        $compressed = gzdeflate($content, 9);
        if ($compressed === false || strlen($compressed) >= $uncompressedSize) {
            $method = 0;
            $compressed = $content;
        }
        $compressedSize = strlen($compressed);

        $archivePath = $file['archivePath'];
        $nameLen = strlen($archivePath);
        $offset = strlen($localData);

        $localData .= pack(
            'VvvvvvVVVvv',
            0x04034b50,
            20,
            $gpFlags,
            $method,
            $dosTime,
            $dosDate,
            $crc,
            $compressedSize,
            $uncompressedSize,
            $nameLen,
            0
        ) . $archivePath . $compressed;

        $extAttr = (0100644 << 16);
        $centralDirectory .= pack(
            'VvvvvvvVVVvvvvvVV',
            0x02014b50,
            0x0314,
            20,
            $gpFlags,
            $method,
            $dosTime,
            $dosDate,
            $crc,
            $compressedSize,
            $uncompressedSize,
            $nameLen,
            0,
            0,
            0,
            0,
            $extAttr,
            $offset
        ) . $archivePath;

        $entryCount++;
    }

    $cdOffset = strlen($localData);
    $cdSize = strlen($centralDirectory);

    $eocd = pack(
        'VvvvvVVv',
        0x06054b50,
        0,
        0,
        $entryCount,
        $entryCount,
        $cdSize,
        $cdOffset,
        0
    );

    $written = file_put_contents($outputPath, $localData . $centralDirectory . $eocd);
    if ($written === false) {
        throw new RuntimeException('Unable to write archive: ' . $outputPath);
    }
}

/**
 * List archive entry names directly from PKZIP central directory (works without ext-zip).
 *
 * @return list<string>
 */
function listZipEntries(string $zipPath): array
{
    $data = file_get_contents($zipPath);
    if (!is_string($data) || strlen($data) < 22) {
        throw new RuntimeException('Invalid ZIP archive: ' . $zipPath);
    }

    $eocdPos = strrpos($data, "\x50\x4b\x05\x06");
    if ($eocdPos === false) {
        throw new RuntimeException('Missing ZIP End of Central Directory record.');
    }

    $eocd = unpack('Vsig/vdisk/vcdDisk/ventriesDisk/ventriesTotal/VcdSize/VcdOffset/vcommentLen', substr($data, $eocdPos, 22));
    if (!is_array($eocd)) {
        throw new RuntimeException('Unable to unpack ZIP EOCD header.');
    }

    $entries = [];
    $cursor = (int) $eocd['cdOffset'];
    $count = (int) $eocd['entriesTotal'];

    for ($i = 0; $i < $count; $i++) {
        $hdr = unpack(
            'Vsig/vverMade/vverNeed/vflags/vmethod/vtime/vdate/Vcrc/VcompSize/VuncompSize/vnameLen/vextraLen/vcommentLen/vdisk/vintAttr/VextAttr/Voffset',
            substr($data, $cursor, 46)
        );
        if (!is_array($hdr) || $hdr['sig'] !== 0x02014b50) {
            throw new RuntimeException('Corrupted ZIP Central Directory header.');
        }
        $nameLen = (int) $hdr['nameLen'];
        $extraLen = (int) $hdr['extraLen'];
        $commentLen = (int) $hdr['commentLen'];
        $entries[] = substr($data, $cursor + 46, $nameLen);
        $cursor += 46 + $nameLen + $extraLen + $commentLen;
    }

    return $entries;
}

/**
 * Build the WISECP release archive and return summary metadata.
 *
 * @return array{outputPath: string, version: string, entryCount: int, entries: list<string>, sha256: string}
 */
function buildReleaseArchive(string $rootDir, ?string $outputPath = null): array
{
    require_once $rootDir
        . DIRECTORY_SEPARATOR . 'coremio'
        . DIRECTORY_SEPARATOR . 'modules'
        . DIRECTORY_SEPARATOR . 'Payment'
        . DIRECTORY_SEPARATOR . 'Paymos'
        . DIRECTORY_SEPARATOR . 'src'
        . DIRECTORY_SEPARATOR . 'Constants.php';

    $version = \Paymos\Wisecp\Constants::PLUGIN_VERSION;
    $pluginName = \Paymos\Wisecp\Constants::PLUGIN_NAME;

    $target = $outputPath ?? ($rootDir . DIRECTORY_SEPARATOR . 'dist' . DIRECTORY_SEPARATOR . $pluginName . '-' . $version . '.zip');
    $collected = collectRuntimeEntries($rootDir);
    writeDeterministicZip($target, $collected['dirs'], $collected['files']);

    $allEntries = array_merge(
        $collected['dirs'],
        array_map(static fn(array $f): string => $f['archivePath'], $collected['files'])
    );

    return [
        'outputPath' => $target,
        'version'    => $version,
        'entryCount' => count($allEntries),
        'entries'    => $allEntries,
        'sha256'     => hash_file('sha256', $target) ?: '',
    ];
}

if (PHP_SAPI === 'cli' && realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)) {
    $rootDir = dirname(__DIR__);
    $outputPath = null;
    foreach (array_slice($argv, 1) as $arg) {
        if (str_starts_with($arg, '--output=')) {
            $outputPath = substr($arg, strlen('--output='));
        }
    }

    $result = buildReleaseArchive($rootDir, $outputPath);
    echo sprintf(
        "Built %s (%d entries, sha256=%s)\n",
        $result['outputPath'],
        $result['entryCount'],
        $result['sha256']
    );
}

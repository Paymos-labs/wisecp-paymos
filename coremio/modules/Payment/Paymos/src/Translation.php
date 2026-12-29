<?php

declare(strict_types=1);

namespace Paymos\Wisecp\Internal;

final class Translation
{
    /** @var list<string> */
    private const SUPPORTED_LOCALES = ['en', 'ru', 'de', 'es', 'tr', 'zh-Hans'];

    /** @var array<string, string> */
    private const ALIASES = [
        'en' => 'en',
        'en-us' => 'en',
        'en-gb' => 'en',
        'english' => 'en',
        'ru' => 'ru',
        'ru-ru' => 'ru',
        'russian' => 'ru',
        'de' => 'de',
        'de-de' => 'de',
        'de-at' => 'de',
        'de-ch' => 'de',
        'german' => 'de',
        'deutsch' => 'de',
        'es' => 'es',
        'es-es' => 'es',
        'es-mx' => 'es',
        'es-419' => 'es',
        'spanish' => 'es',
        'espanol' => 'es',
        'tr' => 'tr',
        'tr-tr' => 'tr',
        'turkish' => 'tr',
        'zh' => 'zh-Hans',
        'zh-cn' => 'zh-Hans',
        'zh-hans' => 'zh-Hans',
        'zh-hans-cn' => 'zh-Hans',
        'zh-sg' => 'zh-Hans',
        'chinese' => 'zh-Hans',
    ];

    /** @var array<string, array<string, mixed>> */
    private static array $rawCache = [];

    /** @var array<string, array<string, string>> */
    private static array $flatCache = [];

    /**
     * @return list<string>
     */
    public static function supportedLocales(): array
    {
        return self::SUPPORTED_LOCALES;
    }

    public static function resolveLocale(?string $locale = null): string
    {
        $candidates = [];
        if ($locale !== null && trim($locale) !== '') {
            $candidates[] = $locale;
        }

        if (class_exists('\\Bootstrap', false) && isset(\Bootstrap::$lang) && is_object(\Bootstrap::$lang) && isset(\Bootstrap::$lang->clang) && is_string(\Bootstrap::$lang->clang)) {
            $candidates[] = \Bootstrap::$lang->clang;
        }
        if (defined('LOCAL_LANG') && is_string(constant('LOCAL_LANG'))) {
            $candidates[] = (string) constant('LOCAL_LANG');
        }

        foreach ($candidates as $candidate) {
            $normalized = strtolower(str_replace('_', '-', trim($candidate)));
            if ($normalized === '') {
                continue;
            }
            if (isset(self::ALIASES[$normalized])) {
                return self::ALIASES[$normalized];
            }
            $prefix = explode('-', $normalized, 2)[0];
            if (isset(self::ALIASES[$prefix])) {
                return self::ALIASES[$prefix];
            }
            return 'en';
        }

        return 'en';
    }

    public static function isEnglish(?string $locale = null): bool
    {
        return self::resolveLocale($locale) === 'en';
    }

    public static function text(string $key, ?string $locale = null): string
    {
        $resolved = self::resolveLocale($locale);
        $catalog = self::catalog($resolved);
        if (isset($catalog[$key])) {
            return $catalog[$key];
        }

        $fallback = self::catalog('en');

        return $fallback[$key] ?? $key;
    }

    /**
     * @return array<string, string>
     */
    public static function all(?string $locale = null): array
    {
        $resolved = self::resolveLocale($locale);
        $fallback = self::catalog('en');
        if ($resolved === 'en') {
            return $fallback;
        }

        return array_replace($fallback, self::catalog($resolved));
    }

    /**
     * Flat string catalog for internal lookups.
     *
     * @return array<string, string>
     */
    public static function catalog(string $locale): array
    {
        if (isset(self::$flatCache[$locale])) {
            return self::$flatCache[$locale];
        }

        $raw = self::rawCatalog($locale);
        $flat = [];
        foreach ($raw as $key => $value) {
            if (is_array($value)) {
                foreach ($value as $nestedKey => $nestedValue) {
                    if (is_scalar($nestedValue)) {
                        $flat[(string) $nestedKey] = (string) $nestedValue;
                    }
                }
            } elseif (is_scalar($value)) {
                $flat[(string) $key] = (string) $value;
            }
        }

        self::$flatCache[$locale] = $flat;

        return $flat;
    }

    /**
     * Raw WISECP-shaped language array (preserving nested ['meta' => ['name' => '...']]).
     *
     * @return array<string, mixed>
     */
    public static function rawCatalog(string $locale): array
    {
        $resolved = self::resolveLocale($locale);
        if (isset(self::$rawCache[$resolved])) {
            return self::$rawCache[$resolved];
        }

        $path = dirname(__DIR__) . '/lang/' . $resolved . '.php';
        $loaded = is_file($path) ? require $path : [];
        self::$rawCache[$resolved] = is_array($loaded) ? $loaded : [];

        return self::$rawCache[$resolved];
    }
}

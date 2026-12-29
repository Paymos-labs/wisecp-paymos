<?php

declare(strict_types=1);

namespace Paymos\Wisecp\Internal;

final class Autoloader
{
    private const INTERNAL_PREFIX = 'Paymos\\Wisecp\\Internal\\';
    private const PLUGIN_PREFIX = 'Paymos\\Wisecp\\';
    private const SDK_PREFIX = 'Paymos\\';

    private static bool $registered = false;

    public static function register(): void
    {
        if (self::$registered) {
            return;
        }

        self::$registered = true;

        // Prepend so the module's vendored Paymos PHP SDK takes precedence over
        // any older paymos/php-sdk version installed in WISECP's root vendor/ directory.
        spl_autoload_register(static function (string $class): void {
            if (strncmp($class, self::INTERNAL_PREFIX, strlen(self::INTERNAL_PREFIX)) === 0) {
                $relative = substr($class, strlen(self::INTERNAL_PREFIX));
                $path = __DIR__ . '/' . str_replace('\\', '/', $relative) . '.php';
                if (is_file($path)) {
                    require_once $path;
                }
                return;
            }

            if (strncmp($class, self::PLUGIN_PREFIX, strlen(self::PLUGIN_PREFIX)) === 0) {
                return;
            }

            if (strncmp($class, self::SDK_PREFIX, strlen(self::SDK_PREFIX)) !== 0) {
                return;
            }

            $relative = str_replace('\\', '/', substr($class, strlen(self::SDK_PREFIX))) . '.php';

            // 1. Vendored SDK inside release ZIP (coremio/modules/Payment/Paymos/vendor/paymos/php-sdk/src/)
            $vendored = dirname(__DIR__) . '/vendor/paymos/php-sdk/src/' . $relative;
            if (is_file($vendored)) {
                require_once $vendored;
                return;
            }

            // 2. Explicit PAYMOS_SDK_SRC override used by CI and isolated preflight runs
            $envSdkSrc = getenv('PAYMOS_SDK_SRC');
            if (is_string($envSdkSrc) && trim($envSdkSrc) !== '') {
                $envBase = rtrim(trim($envSdkSrc), '/\\');
                foreach ([$envBase . '/' . $relative, $envBase . '/src/' . $relative] as $envPath) {
                    if (is_file($envPath)) {
                        require_once $envPath;
                        return;
                    }
                }
            }

            // 3. Composer vendor/paymos/php-sdk/src/ (plugin root or WISECP host root)
            $composerCandidates = [
                dirname(__DIR__, 5) . '/vendor/paymos/php-sdk/src/' . $relative,
                dirname(__DIR__, 4) . '/vendor/paymos/php-sdk/src/' . $relative,
            ];
            foreach ($composerCandidates as $composerPath) {
                if (is_file($composerPath)) {
                    require_once $composerPath;
                    return;
                }
            }

            // 4. Monorepo fallback (../../php-sdk/src/ relative to plugins/wisecp-paymos/)
            $monorepo = dirname(__DIR__, 6) . '/php-sdk/src/' . $relative;
            if (is_file($monorepo)) {
                require_once $monorepo;
            }
        }, true, true);
    }
}

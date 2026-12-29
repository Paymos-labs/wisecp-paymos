<?php

/**
 * Paymos Payments for WISECP v5 — Admin Settings & One-Click Connect Controller.
 *
 * Saves ONLY non-secret module mode (`sandbox` | `live`) and dispatches
 * admin+CSRF protected One-Click Connect / Disconnect operations.
 * ZERO manual API key, API secret, project ID, or webhook secret fields.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Autoloader.php';
\Paymos\Wisecp\Internal\Autoloader::register();

use Paymos\Wisecp\Internal\Config;
use Paymos\Wisecp\Internal\Translation;

if (!function_exists('paymos_wisecp_save_settings')) {
    /**
     * Validate and save WISECP admin Paymos settings (mode only) or handle Connect/Disconnect actions.
     *
     * Enforces administrator authentication and CSRF verification fail-closed.
     * Strips any legacy manual secret fields so credentials are NEVER written into config.php.
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existingConfig
     * @param array<string, mixed> $lang
     * @return array{
     *   status: 'successful'|'error',
     *   http_status: int,
     *   message: string,
     *   config: array<string, mixed>,
     *   data?: array<string, mixed>
     * }
     */
    function paymos_wisecp_save_settings(
        array $input,
        array $existingConfig,
        array $lang = [],
        ?\Paymos $gateway = null
    ): array {
        $locale = isset($input['locale']) && is_string($input['locale']) ? $input['locale'] : null;
        $module = $gateway ?? (class_exists('\\Paymos', false) ? new \Paymos() : null);

        if ($module !== null) {
            $authError = $module->enforceAdminAuth($input, 'connect', true);
            if ($authError !== null) {
                return [
                    'status'      => 'error',
                    'http_status' => $authError['status'],
                    'message'     => (string) ($authError['body']['message'] ?? Translation::text('settings_access_denied', $locale)),
                    'config'      => $existingConfig,
                    'data'        => $authError['body'],
                ];
            }
        } else {
            return [
                'status'      => 'error',
                'http_status' => 500,
                'message'     => 'Paymos module is not loaded.',
                'config'      => $existingConfig,
            ];
        }

        $action = isset($input['action']) && is_string($input['action'])
            ? strtolower(trim($input['action']))
            : 'save';

        if ($action === 'connect_start') {
            $res = $module->connectStart($input);
            return [
                'status'      => $res['status'] === 200 ? 'successful' : 'error',
                'http_status' => $res['status'],
                'message'     => $res['status'] === 200
                    ? Translation::text('connect_waiting', $locale)
                    : (string) ($res['body']['error'] ?? Translation::text('connect_failed', $locale)),
                'config'      => $existingConfig,
                'data'        => $res['body'],
            ];
        }

        if ($action === 'connect_poll') {
            $res = $module->connectPoll($input);
            return [
                'status'      => $res['status'] === 200 ? 'successful' : 'error',
                'http_status' => $res['status'],
                'message'     => $res['status'] === 200
                    ? (string) ($res['body']['status'] ?? 'connected')
                    : (string) ($res['body']['error'] ?? Translation::text('connect_failed', $locale)),
                'config'      => $existingConfig,
                'data'        => $res['body'],
            ];
        }

        if ($action === 'connect_disconnect') {
            $res = $module->connectDisconnect($input);
            return [
                'status'      => $res['status'] === 200 ? 'successful' : 'error',
                'http_status' => $res['status'],
                'message'     => $res['status'] === 200
                    ? Translation::text('config_connection_disconnected', $locale)
                    : (string) ($res['body']['error'] ?? Translation::text('connect_failed', $locale)),
                'config'      => $existingConfig,
                'data'        => $res['body'],
            ];
        }

        $existingSettings = isset($existingConfig['settings']) && is_array($existingConfig['settings'])
            ? $existingConfig['settings']
            : [];

        $rawMode = $input['mode'] ?? ($existingSettings['mode'] ?? Config::ENV_SANDBOX);
        if (!is_scalar($rawMode)) {
            return [
                'status'      => 'error',
                'http_status' => 400,
                'message'     => Translation::text('settings_invalid_mode', $locale),
                'config'      => $existingConfig,
            ];
        }

        $mode = strtolower(trim((string) $rawMode));
        if (!in_array($mode, [Config::ENV_SANDBOX, Config::ENV_LIVE], true)) {
            return [
                'status'      => 'error',
                'http_status' => 400,
                'message'     => Translation::text('settings_invalid_mode', $locale),
                'config'      => $existingConfig,
            ];
        }

        // Preserve non-secret WISECP gateway fields only; explicitly strip any legacy secret keys.
        $cleanSettings = $existingSettings;
        foreach ([
            'environment',
            'project_id',
            'live_api_key',
            'live_api_secret',
            'live_webhook_secret',
            'live_prev_webhook_secret',
            'test_api_key',
            'test_api_secret',
            'test_webhook_secret',
            'test_prev_webhook_secret',
            'api_key',
            'api_secret',
            'webhook_secret',
            'customer_fee_percent',
            'webhook_tolerance',
        ] as $forbiddenKey) {
            unset($cleanSettings[$forbiddenKey]);
        }

        $cleanSettings['mode'] = $mode;

        $updatedConfig = $existingConfig;
        if (!isset($updatedConfig['meta']) || !is_array($updatedConfig['meta'])) {
            $updatedConfig['meta'] = [
                'name'    => 'Paymos',
                'version' => Config::PLUGIN_VERSION,
                'logo'    => 'logo.svg',
            ];
        }
        $updatedConfig['settings'] = $cleanSettings;

        $successMessage = isset($lang['success1']) && is_string($lang['success1']) && $lang['success1'] !== ''
            ? $lang['success1']
            : Translation::text('success1', $locale);

        return [
            'status'      => 'successful',
            'http_status' => 200,
            'message'     => $successMessage,
            'config'      => $updatedConfig,
        ];
    }
}

// Native WISECP admin controller entrypoint when included by WISECP router.
if (isset($controller) && is_object($controller) && isset($config) && is_array($config)) {
    $postInput = isset($_POST) && is_array($_POST) ? $_POST : [];
    $langData = isset($lang) && is_array($lang) ? $lang : [];
    $outcome = paymos_wisecp_save_settings($postInput, $config, $langData);

    if ($outcome['status'] === 'successful' && (($postInput['action'] ?? 'save') === 'save')) {
        $configPath = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'config.php';
        if (class_exists('Utility', false) && method_exists('Utility', 'array_export') && class_exists('FileManager', false) && method_exists('FileManager', 'file_write')) {
            $exported = "<?php\n\ndeclare(strict_types=1);\n\nreturn " . Utility::array_export($outcome['config'], ['pwith' => true]) . ";\n";
            FileManager::file_write($configPath, $exported);
        }
        $config = $outcome['config'];
    }

    http_response_code($outcome['http_status']);
    if (class_exists('Utility', false) && method_exists('Utility', 'jencode')) {
        $response = [
            'status'  => $outcome['status'],
            'message' => $outcome['message'],
        ];
        if (isset($outcome['data'])) {
            $response['data'] = $outcome['data'];
        }
        echo Utility::jencode($response);
    }
}

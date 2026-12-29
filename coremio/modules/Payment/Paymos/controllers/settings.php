<?php

/**
 * Paymos Payments for WISECP v5 — Admin Settings Controller (Write-Only Secrets).
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

use Paymos\Wisecp\Client;
use Paymos\Wisecp\Constants;
use Paymos\Wisecp\Redactor;

if (!class_exists(Constants::class, false)) {
    spl_autoload_register(static function (string $class): void {
        $prefix = 'Paymos\\Wisecp\\';
        if (!str_starts_with($class, $prefix)) {
            return;
        }
        $relative = substr($class, strlen($prefix));
        $file = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
        if (is_file($file)) {
            require_once $file;
        }
    });
}

if (!function_exists('paymos_wisecp_save_settings')) {
    /**
     * Validate and merge WISECP admin Paymos settings with write-only secret semantics.
     *
     * Empty secret inputs preserve previously stored credentials unless an explicit
     * clear flag (clear_live_prev_webhook_secret / clear_test_prev_webhook_secret) is set.
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existingConfig
     * @param array<string, mixed> $lang
     * @return array{status:'successful'|'error', message:string, config:array<string, mixed>}
     */
    function paymos_wisecp_save_settings(array $input, array $existingConfig, array $lang = []): array
    {
        $existingSettings = isset($existingConfig['settings']) && is_array($existingConfig['settings'])
            ? $existingConfig['settings']
            : [];

        $submittedSecrets = [];
        foreach ([
            'live_api_key',
            'live_api_secret',
            'live_webhook_secret',
            'live_prev_webhook_secret',
            'test_api_key',
            'test_api_secret',
            'test_webhook_secret',
            'test_prev_webhook_secret',
        ] as $secretField) {
            if (isset($input[$secretField]) && is_string($input[$secretField]) && trim($input[$secretField]) !== '') {
                $submittedSecrets[] = trim($input[$secretField]);
            }
        }

        $fail = static function (string $detail) use ($existingConfig, $submittedSecrets): array {
            return [
                'status'  => 'error',
                'message' => Redactor::sanitizeForDisplay($detail, $submittedSecrets),
                'config'  => $existingConfig,
            ];
        };

        $environment = strtolower(trim((string) ($input['environment'] ?? ($existingSettings['environment'] ?? 'sandbox'))));
        if ($environment !== 'live' && $environment !== 'sandbox') {
            return $fail('Environment must be either "live" or "sandbox".');
        }

        $projectId = trim((string) ($input['project_id'] ?? ($existingSettings['project_id'] ?? '')));
        try {
            Client::validateProjectId($projectId);
        } catch (InvalidArgumentException $e) {
            return $fail($e->getMessage());
        }

        $resolveWriteOnlySecret = static function (string $field, string $clearFlag = '') use ($input, $existingSettings): string {
            if ($clearFlag !== '' && !empty($input[$clearFlag])) {
                return '';
            }
            $incoming = isset($input[$field]) && is_string($input[$field]) ? trim($input[$field]) : '';
            if ($incoming !== '') {
                return $incoming;
            }

            return isset($existingSettings[$field]) && is_string($existingSettings[$field])
                ? trim($existingSettings[$field])
                : '';
        };

        $resolveWriteOnlyApiKey = static function (string $field) use ($input, $existingSettings): array {
            $existing = isset($existingSettings[$field]) && is_string($existingSettings[$field])
                ? trim($existingSettings[$field])
                : '';

            if (!array_key_exists($field, $input)) {
                return ['ok' => true, 'value' => $existing, 'error' => null];
            }

            $incoming = is_string($input[$field]) ? trim($input[$field]) : '';
            if ($incoming === '') {
                return ['ok' => true, 'value' => $existing, 'error' => null];
            }

            if (
                $existing !== ''
                && ($incoming === Redactor::maskKey($existing) || str_contains($incoming, '****'))
            ) {
                return ['ok' => true, 'value' => $existing, 'error' => null];
            }

            if (str_contains($incoming, '*') || str_contains($incoming, '****')) {
                return [
                    'ok'    => false,
                    'value' => $existing,
                    'error' => 'API key must not contain masked placeholder characters ("*").',
                ];
            }

            return ['ok' => true, 'value' => $incoming, 'error' => null];
        };

        $liveApiKeyRes = $resolveWriteOnlyApiKey('live_api_key');
        if (!$liveApiKeyRes['ok']) {
            return $fail((string) $liveApiKeyRes['error']);
        }
        $liveApiKey = (string) $liveApiKeyRes['value'];

        $testApiKeyRes = $resolveWriteOnlyApiKey('test_api_key');
        if (!$testApiKeyRes['ok']) {
            return $fail((string) $testApiKeyRes['error']);
        }
        $testApiKey = (string) $testApiKeyRes['value'];

        $liveApiSecret = $resolveWriteOnlySecret('live_api_secret');
        $testApiSecret = $resolveWriteOnlySecret('test_api_secret');
        $liveWebhookSecret = $resolveWriteOnlySecret('live_webhook_secret');
        $livePrevWebhookSecret = $resolveWriteOnlySecret('live_prev_webhook_secret', 'clear_live_prev_webhook_secret');
        $testWebhookSecret = $resolveWriteOnlySecret('test_webhook_secret');
        $testPrevWebhookSecret = $resolveWriteOnlySecret('test_prev_webhook_secret', 'clear_test_prev_webhook_secret');

        // Validate Live credentials when configured or active
        if ($environment === 'live' || $liveApiKey !== '' || $liveApiSecret !== '') {
            if ($liveApiKey === '' || $liveApiSecret === '') {
                return $fail('Live mode requires both Live Payment API Key (pk_live_*) and Live API Secret (sk_live_*).');
            }
            try {
                $liveMeta = Redactor::validateCredentialPair($liveApiKey, $liveApiSecret);
            } catch (InvalidArgumentException $e) {
                return $fail($e->getMessage());
            }
            if ($liveMeta['role'] !== 'payment') {
                return $fail('WISECP checkout requires a Payment API key (pk_live_*), not a Payout key (rk_*).');
            }
            if ($liveMeta['environment'] !== 'live') {
                return $fail('Live API key and secret must use pk_live_* and sk_live_* prefixes.');
            }
        }

        // Validate Sandbox credentials when configured or active
        if ($environment === 'sandbox' || $testApiKey !== '' || $testApiSecret !== '') {
            if ($testApiKey === '' || $testApiSecret === '') {
                return $fail('Sandbox mode requires both Sandbox Payment API Key (pk_test_*) and Sandbox API Secret (sk_test_*).');
            }
            try {
                $testMeta = Redactor::validateCredentialPair($testApiKey, $testApiSecret);
            } catch (InvalidArgumentException $e) {
                return $fail($e->getMessage());
            }
            if ($testMeta['role'] !== 'payment') {
                return $fail('WISECP checkout requires a Payment API key (pk_test_*), not a Payout key (rk_*).');
            }
            if ($testMeta['environment'] !== 'sandbox') {
                return $fail('Sandbox API key and secret must use pk_test_* and sk_test_* prefixes.');
            }
        }

        // Validate webhook secrets (any non-empty secret must be valid whsec_*)
        foreach ([
            'Live webhook secret'          => $liveWebhookSecret,
            'Previous live webhook secret' => $livePrevWebhookSecret,
            'Sandbox webhook secret'       => $testWebhookSecret,
            'Previous sandbox webhook secret' => $testPrevWebhookSecret,
        ] as $label => $secretVal) {
            if ($secretVal === '') {
                continue;
            }
            try {
                Redactor::validateWebhookSecret($secretVal);
            } catch (InvalidArgumentException) {
                return $fail("{$label} must match whsec_<printable-ascii> without whitespace or control characters.");
            }
        }

        $rawFee = $input['customer_fee_percent'] ?? ($existingSettings['customer_fee_percent'] ?? 0);
        if (is_bool($rawFee)) {
            return $fail('Customer fee percent must be an integer between 0 and 100.');
        }
        $feePercent = filter_var($rawFee, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 100]]);
        if (!is_int($feePercent)) {
            return $fail('Customer fee percent must be an integer between 0 and 100.');
        }

        $rawTolerance = $input['webhook_tolerance'] ?? ($existingSettings['webhook_tolerance'] ?? Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS);
        if (is_bool($rawTolerance)) {
            return $fail('Webhook replay tolerance must be an integer between 0 and 86400 seconds.');
        }
        $tolerance = filter_var(
            $rawTolerance,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => Constants::MIN_WEBHOOK_TOLERANCE_SECONDS, 'max_range' => Constants::MAX_WEBHOOK_TOLERANCE_SECONDS]]
        );
        if (!is_int($tolerance)) {
            return $fail('Webhook replay tolerance must be an integer between 0 and 86400 seconds.');
        }

        $updatedConfig = $existingConfig;
        if (!isset($updatedConfig['meta']) || !is_array($updatedConfig['meta'])) {
            $updatedConfig['meta'] = [
                'name'    => 'Paymos',
                'version' => Constants::PLUGIN_VERSION,
                'logo'    => 'logo.svg',
            ];
        }
        $updatedConfig['settings'] = array_merge($existingSettings, [
            'environment'              => $environment,
            'project_id'               => $projectId,
            'live_api_key'             => $liveApiKey,
            'live_api_secret'          => $liveApiSecret,
            'live_webhook_secret'      => $liveWebhookSecret,
            'live_prev_webhook_secret' => $livePrevWebhookSecret,
            'test_api_key'             => $testApiKey,
            'test_api_secret'          => $testApiSecret,
            'test_webhook_secret'      => $testWebhookSecret,
            'test_prev_webhook_secret' => $testPrevWebhookSecret,
            'customer_fee_percent'     => $feePercent,
            'webhook_tolerance'        => $tolerance,
        ]);

        $successMessage = isset($lang['success1']) && is_string($lang['success1']) && $lang['success1'] !== ''
            ? $lang['success1']
            : 'Paymos gateway settings saved successfully.';

        return [
            'status'  => 'successful',
            'message' => $successMessage,
            'config'  => $updatedConfig,
        ];
    }
}

// Native WISECP admin controller entrypoint when included by WISECP router.
if (isset($controller) && is_object($controller) && isset($config) && is_array($config)) {
    $postInput = isset($_POST) && is_array($_POST) ? $_POST : [];
    $langData = isset($lang) && is_array($lang) ? $lang : [];
    $outcome = paymos_wisecp_save_settings($postInput, $config, $langData);

    if ($outcome['status'] === 'successful') {
        $configPath = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'config.php';
        if (class_exists('Utility', false) && method_exists('Utility', 'array_export') && class_exists('FileManager', false) && method_exists('FileManager', 'file_write')) {
            $exported = "<?php\n\ndeclare(strict_types=1);\n\nreturn " . Utility::array_export($outcome['config'], ['pwith' => true]) . ";\n";
            FileManager::file_write($configPath, $exported);
        }
        $config = $outcome['config'];
    }

    if (class_exists('Utility', false) && method_exists('Utility', 'jencode')) {
        echo Utility::jencode([
            'status'  => $outcome['status'],
            'message' => $outcome['message'],
        ]);
    }
}

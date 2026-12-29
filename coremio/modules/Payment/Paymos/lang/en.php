<?php

/**
 * Paymos Payments for WISECP v5 — English Localization.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

return [
    'meta' => [
        'name' => 'Paymos Crypto Payments',
    ],
    'invoice-name'                    => 'Paymos (USDT, USDC, USD1, DAI, XAUT)',
    'option-name'                     => 'Pay with Stablecoins or XAUT (Paymos)',
    'description'                     => 'Accept USDT, USDC, USD1, DAI, and gold-backed XAUT across 13 networks via Paymos Hosted Checkout with HMAC-SHA256 verified webhooks.',
    'environment'                     => 'Environment',
    'environment-desc'                => 'Choose Sandbox (pk_test_*) for testing or Live (pk_live_*) for production payments.',
    'environment-sandbox'             => 'Sandbox (Test)',
    'environment-live'                => 'Live (Production)',
    'project-id'                      => 'Project ID',
    'project-id-desc'                 => 'Paymos project identifier starting with prj_.',
    'live-api-key'                    => 'Live Payment API Key',
    'live-api-key-desc'               => 'Production payment key starting with pk_live_.',
    'live-api-secret'                 => 'Live API Secret',
    'live-api-secret-desc'            => 'Production signing secret (sk_live_*). Write-only: leave blank to keep the saved secret.',
    'live-webhook-secret'             => 'Live Webhook Secret',
    'live-webhook-secret-desc'        => 'Primary production webhook secret (whsec_*). Write-only: leave blank to keep the saved secret.',
    'live-prev-webhook-secret'        => 'Previous Live Webhook Secret (Rotation)',
    'live-prev-webhook-secret-desc'   => 'Optional previous whsec_* accepted during zero-downtime key rotation.',
    'test-api-key'                    => 'Sandbox Payment API Key',
    'test-api-key-desc'               => 'Sandbox payment key starting with pk_test_.',
    'test-api-secret'                 => 'Sandbox API Secret',
    'test-api-secret-desc'            => 'Sandbox signing secret (sk_test_*). Write-only: leave blank to keep the saved secret.',
    'test-webhook-secret'             => 'Sandbox Webhook Secret',
    'test-webhook-secret-desc'        => 'Primary sandbox webhook secret (whsec_*). Write-only: leave blank to keep the saved secret.',
    'test-prev-webhook-secret'        => 'Previous Sandbox Webhook Secret (Rotation)',
    'test-prev-webhook-secret-desc'   => 'Optional previous whsec_* accepted during zero-downtime key rotation.',
    'customer-fee-percent'            => 'Customer Fee Share (%)',
    'customer-fee-percent-desc'       => 'Percentage (0–100) of the Paymos processing fee passed to the customer.',
    'webhook-tolerance'               => 'Webhook Replay Tolerance (seconds)',
    'webhook-tolerance-desc'          => 'Maximum allowed timestamp skew in seconds (0–86400; default 300).',
    'webhook-url'                     => 'Webhook Callback URL',
    'webhook-url-desc'                => 'Configure this HTTPS URL in your Paymos Dashboard under Project Webhooks.',
    'secret-configured-placeholder'   => 'Stored securely (leave blank to keep unchanged)',
    'secret-empty-placeholder'        => 'Not configured',
    'save-button'                     => 'Save Settings',
    'success1'                        => 'Paymos gateway settings saved successfully.',
    'error-invalid-config'            => 'Paymos configuration is invalid. Please check your credentials and settings.',
    'error-checkout-unavailable'      => 'Unable to initialize Paymos checkout right now. Please try again or contact support.',
    'pay-button'                      => 'Continue to Paymos Hosted Checkout',
    'redirect-notice'                 => 'You will be redirected to Paymos Hosted Checkout to complete your payment.',
];

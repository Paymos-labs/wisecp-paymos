<?php

/**
 * Paymos Payments for WISECP v5 — Module Configuration Defaults.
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
        'name'    => 'Paymos',
        'version' => '1.0.0',
        'logo'    => 'logo.svg',
    ],
    'status'   => true,
    'settings' => [
        'environment'              => 'sandbox',
        'project_id'               => '',
        'live_api_key'             => '',
        'live_api_secret'          => '',
        'live_webhook_secret'      => '',
        'live_prev_webhook_secret' => '',
        'test_api_key'             => '',
        'test_api_secret'          => '',
        'test_webhook_secret'      => '',
        'test_prev_webhook_secret' => '',
        'customer_fee_percent'     => 0,
        'webhook_tolerance'        => 300,
        'commission_rate'          => 0,
        'force_convert_to'         => 0,
        'accepted_countries'       => [],
        'unaccepted_countries'     => [],
    ],
];

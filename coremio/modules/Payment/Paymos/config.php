<?php

/**
 * Paymos Payments for WISECP v5 — Module Configuration Defaults.
 *
 * Credentials and webhook secrets are NEVER stored in this file:
 * they are provisioned atomically via One-Click Connect Paymos and
 * sealed in AES-256-GCM inside paymos_wisecp_settings.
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
        'version' => '1.1.0',
        'logo'    => 'logo.svg',
    ],
    'status'   => true,
    'settings' => [
        'mode'                 => 'sandbox',
        'commission_rate'      => 0,
        'force_convert_to'     => 0,
        'accepted_countries'   => [],
        'unaccepted_countries' => [],
    ],
];

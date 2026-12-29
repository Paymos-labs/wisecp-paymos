<?php

/**
 * Paymos Payments for WISECP v5 — Turkish Localization.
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
        'name' => 'Paymos Kripto Ödemeleri',
    ],
    'invoice-name'                    => 'Paymos (USDT, USDC, USD1, DAI, XAUT)',
    'option-name'                     => 'Stablecoin veya XAUT ile Öde (Paymos)',
    'description'                     => 'Paymos Hosted Checkout ve HMAC-SHA256 doğrulamalı webhook desteğiyle 13 ağda USDT, USDC, USD1, DAI ve altın destekli XAUT ödemeleri kabul edin.',
    'environment'                     => 'Ortam',
    'environment-desc'                => 'Test için Sandbox (pk_test_*), gerçek ödemeler için Canlı (pk_live_*) ortamını seçin.',
    'environment-sandbox'             => 'Sandbox (Test)',
    'environment-live'                => 'Canlı (Üretim)',
    'project-id'                      => 'Proje Kimliği (Project ID)',
    'project-id-desc'                 => 'prj_ ile başlayan Paymos proje kimliği.',
    'live-api-key'                    => 'Canlı Ödeme API Anahtarı',
    'live-api-key-desc'               => 'pk_live_ ile başlayan üretim ödeme anahtarı.',
    'live-api-secret'                 => 'Canlı API Gizli Anahtarı',
    'live-api-secret-desc'            => 'Üretim imzalama anahtarı (sk_live_*). Salt yazılır: mevcut değeri korumak için boş bırakın.',
    'live-webhook-secret'             => 'Canlı Webhook Gizli Anahtarı',
    'live-webhook-secret-desc'        => 'Birincil üretim webhook anahtarı (whsec_*). Salt yazılır: mevcut değeri korumak için boş bırakın.',
    'live-prev-webhook-secret'        => 'Önceki Canlı Webhook Anahtarı (Rotasyon)',
    'live-prev-webhook-secret-desc'   => 'Kesintisiz anahtar rotasyonu sırasında kabul edilecek isteğe bağlı önceki whsec_* anahtarı.',
    'test-api-key'                    => 'Sandbox Ödeme API Anahtarı',
    'test-api-key-desc'               => 'pk_test_ ile başlayan test ödeme anahtarı.',
    'test-api-secret'                 => 'Sandbox API Gizli Anahtarı',
    'test-api-secret-desc'            => 'Test imzalama anahtarı (sk_test_*). Salt yazılır: mevcut değeri korumak için boş bırakın.',
    'test-webhook-secret'             => 'Sandbox Webhook Gizli Anahtarı',
    'test-webhook-secret-desc'        => 'Birincil test webhook anahtarı (whsec_*). Salt yazılır: mevcut değeri korumak için boş bırakın.',
    'test-prev-webhook-secret'        => 'Önceki Sandbox Webhook Anahtarı (Rotasyon)',
    'test-prev-webhook-secret-desc'   => 'Kesintisiz anahtar rotasyonu sırasında kabul edilecek isteğe bağlı önceki whsec_* anahtarı.',
    'customer-fee-percent'            => 'Müşteri Komisyon Payı (%)',
    'customer-fee-percent-desc'       => 'Paymos işlem ücretinin müşteriye yansıtılacak yüzdesi (0–100).',
    'webhook-tolerance'               => 'Webhook Zaman Toleransı (saniye)',
    'webhook-tolerance-desc'          => 'İzin verilen en fazla zaman damgası sapması (0–86400 saniye; varsayılan 300).',
    'webhook-url'                     => 'Webhook Geri Bildirim URL\'si',
    'webhook-url-desc'                => 'Bu HTTPS adresini Paymos Paneli > Proje Webhookları bölümüne ekleyin.',
    'secret-configured-placeholder'   => 'Güvenli biçimde saklandı (değiştirmemek için boş bırakın)',
    'secret-empty-placeholder'        => 'Yapılandırılmadı',
    'save-button'                     => 'Ayarları Kaydet',
    'success1'                        => 'Paymos ödeme modülü ayarları başarıyla kaydedildi.',
    'error-invalid-config'            => 'Paymos yapılandırması geçersiz. Lütfen anahtarlarınızı ve ayarlarınızı kontrol edin.',
    'error-checkout-unavailable'      => 'Paymos ödeme sayfası şu anda başlatılamıyor. Lütfen tekrar deneyin veya destek ile iletişime geçin.',
    'pay-button'                      => 'Paymos Güvenli Ödeme Sayfasına Devam Et',
    'redirect-notice'                 => 'Ödemenizi tamamlamak için Paymos Hosted Checkout sayfasına yönlendirileceksiniz.',
];

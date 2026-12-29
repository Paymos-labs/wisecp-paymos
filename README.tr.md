# WISECP v5 için Paymos

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru.md) | [Español](README.es.md) | [Deutsch](README.de.md) | **Türkçe**

`paymos/php-sdk` üzerine kurulu **WISECP v5** resmi Paymos ödeme ağ geçidi modülüdür.

Paymos Hosted Checkout üzerinden 13 ana ağda **4 stablecoin (`USDT`, `USDC`, `USD1`, `DAI`)** ve **altın destekli `XAUT`** kabul edin. Zincir üzerindeki ödeme onaylandığında modül imzalı webhook’u doğrular, Paymos API üzerinden canlı ters doğrulama yapar ve WISECP faturasını tam bir kez ödenmiş olarak işler; böylece hizmet provizyonu ve otomasyon kurallarınız otomatik çalışır.

## Gereksinimler

- WISECP v5
- `curl`, `hash`, `json`, `mbstring`, `openssl` ve `pdo` uzantıları etkin PHP 8.1, 8.2, 8.3 veya 8.4
- **HTTPS** üzerinden çalışan bir WISECP panel URL’si — düz HTTP üzerinden bağlantı reddedilir
- Paymos panelinde hedef projenin seçili olduğu bir Paymos hesabı

WISECP sunucusunda Composer çalıştırmanız gerekmez: sürüm arşivi `paymos/php-sdk` (`^1.14`) kütüphanesini `coremio/modules/Payment/Paymos/vendor/paymos/php-sdk/` dizininde hazır olarak içerir ve kendi otomatik yükleyicisini öncelikli kaydeder. Yönetim ve ödeme ekranı metinleri 6 dilde sunulur: İngilizce (`en`), Rusça (`ru`), Almanca (`de`), İspanyolca (`es`), Türkçe (`tr`) ve Basitleştirilmiş Çince (`zh-Hans`).

## Kurulum ve tek tıkla bağlantı

1. En güncel `paymos-wisecp-vX.Y.Z.zip` paketini [GitHub Releases](https://github.com/Paymos-labs/wisecp-paymos/releases/latest) sayfasından indirin.
2. Arşivi WISECP kök dizinine aşağıdaki yapıyı oluşturacak şekilde çıkarın:

   ```text
   coremio/modules/Payment/Paymos/
     Paymos.php
     config.php
     controllers/settings.php
     lang/{en,ru,de,es,tr,zh-Hans}.php
     src/
     vendor/paymos/php-sdk/
   ```

3. **WISECP Admin → Ayarlar → Faturalandırma → Ödeme Ağ Geçitleri** bölümünden **Paymos** modülünü etkinleştirin.
4. Paymos panelinde hedef projenizi açın, WISECP Paymos modül ayarlarında **Paymos’u bağla** düğmesine tıklayın ve açılan Paymos sekmesinde kurulumu onaylayın.

Her satıcı gömülü kimlik bilgisi, proje ID’si veya gizli anahtar içermeyen aynı paketi kurar. Tek onay hem **Sandbox** hem **Canlı** (Live) ortamlarını atomik olarak yapılandırır ve imzalı webhook adresini kaydeder:

```text
https://<your-wisecp-domain>/payment/Paymos/callback_process
```

Bağlantıdan sonra ayarlarda yalnızca **Bağlantı** (Bağla / Yeniden bağla / Bağlantıyı kes) ve **Mod** (`Sandbox` veya `Canlı`) yer alır — elle girilen API anahtarı, API gizli anahtarı, proje ID’si veya webhook gizli anahtarı alanı bulunmaz.

## Şifreli kimlik bilgisi saklama

Sandbox ve Canlı kimlik bilgileri ile geçici cihaz akışı durumu, WISECP’nin `Config::get('crypt/system')` (veya `CRYPT_KEY`) anahtarından türetilen kimlik doğrulamalı **AES-256-GCM** zarfı (`Paymos\Plugin\AesGcmEnvelope`) içinde mühürlenir ve `paymos_wisecp_settings` tablosunda saklanır. Gizli bilgiler günlüklerde ve hata çıktılarında gizlenir (`Config::redactSecrets()` / `__debugInfo()`) ve `config.php` ya da HTML çıktısına yazılmaz.

Modül çalışma zamanı verilerini 5 yalıtılmış tabloda tutar (`MySQL`/`MariaDB`, `PostgreSQL` ve `SQLite` uyumlu):
- `paymos_wisecp_settings`
- `paymos_wisecp_webhook_events`
- `paymos_wisecp_invoice_snapshots`
- `paymos_wisecp_refund_intents`
- `paymos_wisecp_refund_observations`

## Ödeme, webhook’lar ve mutabakat

- **Çökmeye dayanıklı fatura oluşturma:** `POST /v1/invoices` gönderilmeden önce `creating` kaydı saklanır; yanıt kaybolursa aynı `external_order_id`, tutar, para birimi, `client_id` ve `products[]` (`InvoicePresentation::normalizeProducts()`) ile istek güvenle yeniden oynatılır.
- **Fail-closed fatura yenileme:** Süresi dolmuş veya tutarı değişmiş bir faturayı yenilemeden önce eski Paymos faturası `InvoiceReplacement::close()` ile kapatılır. Eski faturanın kapandığı doğrulanamazsa çift ödemeyi önlemek için yenileme manuel incelemeye alınır.
- **İmzalı webhook’lar ve ortam yalıtımı:**
  - `/payment/Paymos/callback_process` (ve `/payment/Paymos/callback`) adresine gelen webhook’lar `MultiEnvironmentWebhookVerifier` ile Sandbox ve Canlı ortamları genelinde doğrulanır ve sahip-kilitli rezervasyonlarla tekilleştirilir (`200` işlenmiş yinelenen olay, `409` eşzamanlı süren işlem, `401` geçersiz/eski imza).
  - `EnvironmentGuard::matchesIsTest()` ve `EnvironmentGuard::isSettlementAllowed()`, Sandbox olaylarının Canlı WISECP siparişlerini kapatmasını engeller (ödeme işlemeden HTTP `200` ve idempotent inceleme notu).
  - Nihai olaylar `InvoiceReverseVerifier` ile canlı `GET /v1/invoices/{id}` ters doğrulamasından ve `AmountGuard::isSafeToComplete()` tutar kontrolünden geçer.
  - `invoice.paid_late` olayı otomatik bakiye işlemeden yalnızca idempotent `paid_late_noted` notu olarak kaydedilir.
- **Zamanlanmış mutabakat:** WISECP cron görevinden `Paymos::runScheduledReconciliation()` çağrısı (600 sn sınır, 30 sn sapma toleransı, son 24 saat, 50’lik parti) ödenmemiş faturaları ve bekleyen iadeleri mutabık kılar.

## İadeler

Paymos `/v1/refunds` üzerinden sunucu tarafından hesaplanan `full` ve `overpayment` (`paid_over`) iadelerini destekler; fonlar kesinlikle ilk yatırma işlemindeki doğrulanmış `first_sender` adresine gönderilir. Yönetilmeyen alanlar (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) API çağrısından önce reddedilir.

- **Asenkron güvenli `Paymos::refund()`:** İade `created`, `processing` veya `unknown` durumundayken WISECP faturasını asla iade edildi olarak işaretlemez. Paymos `completed` durumunu onayladığında `RefundAdapter::applyCompleted()` `full` iadeyi tam bir kez WISECP’ye yansıtır, `overpayment` iadede ise faturayı ödenmiş tutarak not ekler.
- **Harici iade keşfi:** `RefundDiscovery::page()` doğrudan Paymos panelinden veya API’den oluşturulan iadeleri algılar ve yerel yansıtmadan önce 4 ortam/işlem doğrulamasını uygular.

## Bağlantılar ve Lisans

- [Dokümantasyon](https://paymos.io/tr/docs/overview)
- [Kaynak kodu ve sorunlar](https://github.com/Paymos-labs/wisecp-paymos)
- [Değişiklik günlüğü](CHANGELOG.md)
- [Güvenlik politikası](SECURITY.md)
- [Destek](mailto:support@paymos.io)
- Lisans: [MIT](LICENSE) — © 2026 Paymos Labs

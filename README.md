# Paymos for WISECP v5

**English** | [简体中文](README.zh-CN.md) | [Русский](README.ru.md) | [Español](README.es.md) | [Deutsch](README.de.md) | [Türkçe](README.tr.md)

Official Paymos payment gateway module for **WISECP v5**, built on `paymos/php-sdk`.

Accept **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** and **gold-backed `XAUT`** across 13 mainnet networks through Paymos Hosted Checkout. When an on-chain deposit confirms, the gateway verifies the signed webhook, performs live reverse verification against the Paymos API, and settles the WISECP invoice once so provisioning and billing automation run automatically.

## Requirements

- WISECP v5
- PHP 8.1, 8.2, 8.3, or 8.4 with `curl`, `hash`, `json`, `mbstring`, `openssl`, and `pdo` extensions
- An **HTTPS** WISECP panel URL — connecting over plain HTTP is rejected
- A Paymos account with the target project selected in the Paymos dashboard

No Composer command is required on the WISECP host: the release archive bundles `paymos/php-sdk` (`^1.14`) under `coremio/modules/Payment/Paymos/vendor/paymos/php-sdk/` and prepends its own autoloader so older SDK copies elsewhere on the host cannot shadow it. Admin and checkout copy ships in 6 locales: English (`en`), Russian (`ru`), German (`de`), Spanish (`es`), Turkish (`tr`), and Simplified Chinese (`zh-Hans`).

## Install and connect

1. Download the latest `paymos-wisecp-vX.Y.Z.zip` package from [GitHub Releases](https://github.com/Paymos-labs/wisecp-paymos/releases/latest).
2. Extract the archive into your WISECP root directory so the module files sit at:

   ```text
   coremio/modules/Payment/Paymos/
     Paymos.php
     config.php
     controllers/settings.php
     lang/{en,ru,de,es,tr,zh-Hans}.php
     src/
     vendor/paymos/php-sdk/
   ```

3. In **WISECP Admin → Settings → Billing → Payment Gateways**, activate **Paymos**.
4. Open the desired project in the Paymos dashboard, click **Connect Paymos** in the WISECP Paymos module settings, and approve this installation in the Paymos tab.

Every merchant installs the exact same package with zero embedded credentials, project IDs, or secrets. One approval provisions both **Sandbox** and **Live** environments atomically and registers the signed webhook callback URL:

```text
https://<your-wisecp-domain>/payment/Paymos/callback_process
```

After connecting, the module settings show only **Connection** (Connect / Reconnect / Disconnect) and **Mode** (`Sandbox` or `Live`) — never manual API key, API secret, project ID, or webhook secret fields.

## Encrypted credential storage

Sandbox and Live credentials and temporary device-flow state are sealed inside an authenticated **AES-256-GCM** envelope (`Paymos\Plugin\AesGcmEnvelope`) keyed from WISECP's `Config::get('crypt/system')` (or `CRYPT_KEY`) with platform-scoped AAD (`paymos-wisecp-credentials-v1` / `paymos-wisecp-connect-state-v1`) and stored in `paymos_wisecp_settings`. Secrets are redacted in logs and debug dumps (`Config::redactSecrets()` / `__debugInfo()`) and never written back to `config.php` or HTML.

The module isolates all runtime state into 5 prefixed database tables (`MySQL`/`MariaDB`, `PostgreSQL`, and `SQLite` compatible):
- `paymos_wisecp_settings`
- `paymos_wisecp_webhook_events`
- `paymos_wisecp_invoice_snapshots`
- `paymos_wisecp_refund_intents`
- `paymos_wisecp_refund_observations`

## Checkout, webhooks, and reconciliation

- **Crash-safe invoice creation:** Persists a `creating` snapshot before calling `POST /v1/invoices` and replays the identical `external_order_id`, amount, currency, `client_id`, and `products[]` (via `InvoicePresentation::normalizeProducts()`) if a response is lost.
- **Fail-closed invoice replacement:** Before replacing an expired or changed invoice, the module closes the previous Paymos invoice via `InvoiceReplacement::close()`. If the old invoice is paid, still payable, unreachable, or returns 404, replacement is blocked for manual review so the buyer cannot pay twice.
- **Signed webhooks and cross-environment isolation:**
  - Incoming webhooks on `/payment/Paymos/callback_process` (and `/payment/Paymos/callback`) are verified across Sandbox and Live via `MultiEnvironmentWebhookVerifier` (constant-time HMAC-SHA256, dual-`v1=` rotation, 300-second replay window) and deduplicated with owner-fenced database reservations (`200` on committed duplicate, `409` on active in-flight delivery, `401` on invalid/stale signature).
  - `EnvironmentGuard::matchesIsTest()` and `EnvironmentGuard::isSettlementAllowed()` prevent Sandbox events from ever settling a Live WISECP order (returning HTTP `200` with an idempotent manual-review note and zero settlement).
  - Terminal events undergo live reverse verification (`GET /v1/invoices/{id}` via `InvoiceReverseVerifier`) and `AmountGuard::isSafeToComplete()` triangulation before settling once under a per-invoice advisory lock.
  - `invoice.paid_late` is recorded strictly as an idempotent `paid_late_noted` manual-review note without auto-crediting.
- **Scheduled reconciliation:** Call `Paymos::runScheduledReconciliation()` from WISECP cron (throttled to 600 s with 30 s jitter, 24-hour lookback, batch size 50) to reconcile unpaid invoices via `InvoiceReconciler` and pending/external refunds.

## Refunds

Supports server-calculated `full` and `overpayment` (`paid_over`) refunds through Paymos `/v1/refunds`, strictly returning funds to the verified `first_sender` address recorded on the original deposit. Unmanaged fields (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) are rejected before any API call.

- **Async-safe `Paymos::refund()`:** Never marks a WISECP invoice refunded while the Paymos refund is `created`, `processing`, or `unknown`. Once Paymos confirms `completed` (via signed `withdrawal.completed` webhook or cron reconciliation), `RefundAdapter::applyCompleted()` projects the native WISECP refund exactly once for `full` refunds and records a note (keeping the invoice paid) for `overpayment` refunds.
- **External refund discovery:** `RefundDiscovery::page()` detects refunds initiated directly in the Paymos Dashboard or API and enforces 4 cross-environment and transaction-parity guards before local projection.

## Links & License

- [Documentation](https://paymos.io/docs/overview)
- [Source & Issues](https://github.com/Paymos-labs/wisecp-paymos)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [Support](mailto:support@paymos.io)
- License: [MIT](LICENSE) — © 2026 Paymos Labs

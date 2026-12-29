# Paymos Payments for WISECP v5

Official zero-dependency Paymos Merchant API v1 payment gateway module for **WISECP v5**.

Accept **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **gold-backed `XAUT`** across **13 deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) with invoicing in **45 ISO 4217 fiat currencies** via Paymos Hosted Checkout.

## Highlights

- **Zero runtime dependencies**: requires only PHP 8.1+ with standard extensions (`curl`, `hash`, `json`, `mbstring`).
- **Native WISECP v5 module**: `coremio/modules/Payment/Paymos/` with English (`en.php`) and Turkish (`tr.php`) localization and write-only secret handling in `controllers/settings.php`.
- **Canonical HMAC-SHA256 request signing**: passes 20/20 Paymos SDK conformance vectors (`Authorization: HMAC-SHA256 {key}:{signature}`, `X-Request-Timestamp`, RFC 3986 encode-before-sort query, empty body hash `""`).
- **Fail-closed webhook verification**:
  - Enforces `POST`, `Content-Type: application/json` (allowing `application/json; charset=utf-8`), 1 MiB body limit, strict UTF-8, duplicate JSON key rejection, and JSON depth `<= 32`.
  - Constant-time `X-Webhook-Signature` verification across primary and rotated previous `whsec_*` secrets with zero secret-presence oracle (`401`).
  - Atomic `flock(LOCK_EX)` claim-before-dispatch deduplication (`409` on concurrent `in_progress`, `200` on duplicate, claim rollback + `500` on transient failure).
  - Mandatory **reverse-verification** (`GET /v1/invoices/{id}`) on terminal `invoice.*` events (`invoice.paid`, `invoice.paid_over`, `invoice.underpaid`, `invoice.expired`, `invoice.cancelled`), and note-only handling (no `GET`, no reopen) for `invoice.paid_late`.
  - Strict cross-environment isolation (`is_test` vs gateway mode and stored order attempt) and monotonic terminal status transitions.
- **Server-calculated refunds**: supports `POST /v1/refunds` (`full` and `overpayment` modes).

## Installation

1. Build or download the release archive (`Paymos-WISECP-<version>.zip`).
2. Extract the archive into your WISECP installation root so files land in `coremio/modules/Payment/Paymos/`.
3. In WISECP Admin, go to **Settings → Billing → Payment Gateways**, locate **Paymos**, and configure:
   - **Environment**: `Sandbox` (`pk_test_*` / `sk_test_*`) or `Live` (`pk_live_*` / `sk_live_*`)
   - **Project ID**: `prj_*`
   - **API Key**, **API Secret**, and **Webhook Secret** (`whsec_*`; optional rotated previous secret)
4. In your [Paymos Dashboard](https://paymos.io), configure your Project Webhook URL to point to the WISECP callback endpoint displayed in the module settings.

## Local Verification & Release Packaging

Run the standalone zero-dependency test suite (no Composer required):

```bash
php tests/run.php
```

Build a deterministic WISECP installation ZIP archive (pure PHP PKZIP 2.0, no `ext-zip` required):

```bash
php scripts/build-zip.php
# or with a custom output path:
php scripts/build-zip.php --output=/tmp/Paymos-WISECP.zip
```

## Support & Documentation

- Website & Docs: [https://paymos.io](https://paymos.io)
- Support: [support@paymos.io](mailto:support@paymos.io)
- Security disclosures: [SECURITY.md](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).

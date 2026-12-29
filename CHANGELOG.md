# Changelog

All notable changes to `paymos/wisecp-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-29

- feat(commercial-plugins): refactor 6 commercial plugins onto paymos/php-sdk with One-Click Connect and refunds

### Changed
- Rebuilt the WISECP v5 gateway module strictly on `paymos/php-sdk` (`^1.14`, PHP 8.1–8.4) and removed all legacy standalone protocol/crypto classes.
- Replaced manual API key / webhook secret configuration fields with RFC 8628 One-Click Connect Paymos (`DeviceConnectClient`) and AES-256-GCM encrypted credential storage (`AesGcmEnvelope`) keyed from WISECP's `Config::get('crypt/system')` / `CRYPT_KEY`.
- Added 5 prefixed relational storage tables (`paymos_wisecp_{settings,webhook_events,invoice_snapshots,refund_intents,refund_observations}`) with MySQL/MariaDB, PostgreSQL, and SQLite support.
- Added crash-safe `STATUS_CREATING` checkout recovery, fail-closed `InvoiceReplacement`, `InvoicePresentation::normalizeProducts()`, `MultiEnvironmentWebhookVerifier`, `EnvironmentGuard`, `InvoiceReverseVerifier`, `AmountGuard`, scheduled `Reconciler`, and async-safe `RefundAdapter` (`full` + `overpayment` + `RefundDiscovery`).
- Shipped 6 complete admin/checkout locales (`en`, `ru`, `de`, `es`, `tr`, `zh-Hans`) and 6 localized READMEs, plus version-agnostic PHP 8.1–8.4 CI and deterministic GitHub Release ZIP packaging with vendored `paymos/php-sdk`.

## [1.0.0] - 2026-12-29

### Added
- Native WISECP v5 payment gateway module (`coremio/modules/Payment/Paymos/`) with English (`en.php`) and Turkish (`tr.php`) localization and write-only admin secret management (`controllers/settings.php`).
- Zero-dependency PHP 8.1+ Paymos Merchant API v1 core (`Constants`, `Redactor`, `Signer`, `Client`, `ProblemDetails`, `PaymosException`, `WebhookVerifier`, `StateStoreInterface`, `FileStateStore`, `WebhookProcessor`).
- 20/20 Paymos SDK conformance vector compliance, 45 ISO 4217 fiat currency catalog, 4 stablecoins vs gold-backed XAUT separation, 13 deposit vs 11 withdrawal networks, and 9 canonical invoice statuses.
- Fail-closed HMAC-SHA256 webhook verification with dual-secret rotation, zero-oracle `401` handling, `flock()`-backed atomic deduplication, mandatory reverse-verification `GET /v1/invoices/{id}`, cross-environment isolation, and monotonic settlement.
- Deterministic pure-PHP PKZIP 2.0 release packager (`scripts/build-zip.php`) and PHP 8.1–8.4 GitHub Actions CI.

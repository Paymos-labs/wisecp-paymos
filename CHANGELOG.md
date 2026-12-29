# Changelog

All notable changes to `paymos/wisecp-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-29

### Added
- Native WISECP v5 payment gateway module (`coremio/modules/Payment/Paymos/`) with English (`en.php`) and Turkish (`tr.php`) localization and write-only admin secret management (`controllers/settings.php`).
- Zero-dependency PHP 8.1+ Paymos Merchant API v1 core (`Constants`, `Redactor`, `Signer`, `Client`, `ProblemDetails`, `PaymosException`, `WebhookVerifier`, `StateStoreInterface`, `FileStateStore`, `WebhookProcessor`).
- 20/20 Paymos SDK conformance vector compliance, 45 ISO 4217 fiat currency catalog, 4 stablecoins vs gold-backed XAUT separation, 13 deposit vs 11 withdrawal networks, and 9 canonical invoice statuses.
- Fail-closed HMAC-SHA256 webhook verification with dual-secret rotation, zero-oracle `401` handling, `flock()`-backed atomic deduplication, mandatory reverse-verification `GET /v1/invoices/{id}`, cross-environment isolation, and monotonic settlement.
- Deterministic pure-PHP PKZIP 2.0 release packager (`scripts/build-zip.php`) and PHP 8.1–8.4 GitHub Actions CI.

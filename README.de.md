# Paymos für WISECP v5

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru.md) | [Español](README.es.md) | **Deutsch** | [Türkçe](README.tr.md)

Offizielles Paymos-Zahlungsgateway-Modul für **WISECP v5** auf Basis von `paymos/php-sdk`.

Akzeptieren Sie **4 Stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** sowie das **goldgedeckte `XAUT`** auf 13 Mainnet-Netzwerken über Paymos Hosted Checkout. Sobald eine Einzahlung on-chain bestätigt wird, prüft das Modul den signierten Webhook, führt eine Live-Rückwärtsprüfung gegen die Paymos-API aus und bucht die WISECP-Rechnung genau einmal als bezahlt, sodass Provisioning und Abrechnungsregeln automatisch greifen.

## Voraussetzungen

- WISECP v5
- PHP 8.1, 8.2, 8.3 oder 8.4 mit den Erweiterungen `curl`, `hash`, `json`, `mbstring`, `openssl` und `pdo`
- Eine **HTTPS**-WISECP-Panel-URL — Verbindungen über unverschlüsseltes HTTP werden abgelehnt
- Ein Paymos-Konto mit ausgewähltem Zielprojekt im Paymos-Dashboard

Auf dem WISECP-Server ist kein Composer-Schritt erforderlich: Das Release-Archiv enthält `paymos/php-sdk` (`^1.14`) direkt unter `coremio/modules/Payment/Paymos/vendor/paymos/php-sdk/` und registriert seinen Autoloader vorrangig, damit ältere SDK-Kopien auf dem Host ihn nicht überschatten können. Admin- und Checkout-Texte werden in 6 Sprachen ausgeliefert: Englisch (`en`), Russisch (`ru`), Deutsch (`de`), Spanisch (`es`), Türkisch (`tr`) und Chinesisch (vereinfacht) (`zh-Hans`).

## Installation und Verbindung

1. Laden Sie das aktuelle Paket `paymos-wisecp-vX.Y.Z.zip` von [GitHub Releases](https://github.com/Paymos-labs/wisecp-paymos/releases/latest) herunter.
2. Entpacken Sie das Archiv in das Stammverzeichnis Ihrer WISECP-Installation, sodass folgende Struktur entsteht:

   ```text
   coremio/modules/Payment/Paymos/
     Paymos.php
     config.php
     controllers/settings.php
     lang/{en,ru,de,es,tr,zh-Hans}.php
     src/
     vendor/paymos/php-sdk/
   ```

3. Aktivieren Sie unter **WISECP Admin → Einstellungen → Abrechnung → Zahlungsgateways** das Modul **Paymos**.
4. Öffnen Sie das gewünschte Projekt im Paymos-Dashboard, klicken Sie in den WISECP-Paymos-Moduleinstellungen auf **Paymos verbinden** und bestätigen Sie die Installation im Paymos-Tab.

Jeder Händler installiert dasselbe Paket ohne eingebettete Zugangsdaten, Projekt-ID oder Geheimnisse. Eine einzige Bestätigung richtet **Sandbox** und **Live** atomar ein und registriert den signierten Webhook-Endpunkt:

```text
https://<your-wisecp-domain>/payment/Paymos/callback_process
```

Nach der Verbindung zeigen die Einstellungen ausschließlich **Verbindung** (Verbinden / Neu verbinden / Trennen) und **Modus** (`Sandbox` oder `Live`) — niemals manuelle Felder für API-Schlüssel, API-Secret, Projekt-ID oder Webhook-Secret.

## Verschlüsselte Speicherung von Geheimnissen

Zugangsdaten für Sandbox und Live sowie der temporäre Device-Flow-Zustand werden in einem authentifizierten **AES-256-GCM**-Umschlag (`Paymos\Plugin\AesGcmEnvelope`) mit dem WISECP-Schlüssel (`Config::get('crypt/system')` bzw. `CRYPT_KEY`) und plattformspezifischem AAD (`paymos-wisecp-credentials-v1` / `paymos-wisecp-connect-state-v1`) verschlüsselt und in `paymos_wisecp_settings` gespeichert. Geheimnisse werden in Protokollen und Debug-Ausgaben geschwärzt (`Config::redactSecrets()` / `__debugInfo()`) und niemals in `config.php` oder HTML geschrieben.

Das Modul verwendet 5 isolierte Tabellen mit eigenem Präfix (`MySQL`/`MariaDB`, `PostgreSQL` und `SQLite` kompatibel):
- `paymos_wisecp_settings`
- `paymos_wisecp_webhook_events`
- `paymos_wisecp_invoice_snapshots`
- `paymos_wisecp_refund_intents`
- `paymos_wisecp_refund_observations`

## Checkout, Webhooks und Abgleich

- **Absturzsichere Rechnungserstellung:** Speichert vor `POST /v1/invoices` einen `creating`-Eintrag und wiederholt bei verlorener Antwort exakt dieselbe `external_order_id`, denselben Betrag, dieselbe Währung, `client_id` und `products[]` (über `InvoicePresentation::normalizeProducts()`).
- **Fail-closed-Ersetzung:** Vor dem Ersetzen einer abgelaufenen oder geänderten Rechnung schließt das Modul die alte Paymos-Rechnung über `InvoiceReplacement::close()`. Lässt sich der Abschluss nicht nachweisen, wird die Ersetzung zur manuellen Prüfung blockiert, um Doppelzahlungen zu verhindern.
- **Signierte Webhooks und Umgebungsisolation:**
  - Eingehende Webhooks auf `/payment/Paymos/callback_process` (und `/payment/Paymos/callback`) werden über `MultiEnvironmentWebhookVerifier` für Sandbox und Live geprüft (zeitkonstantes HMAC-SHA256, Dual-`v1=`-Rotation, 300-Sekunden-Zeitfenster) und über Owner-fenced-Reservierungen dedupliziert (`200` bei verarbeitetem Duplikat, `409` bei laufender Zustellung, `401` bei ungültiger oder abgelaufener Signatur).
  - `EnvironmentGuard::matchesIsTest()` und `EnvironmentGuard::isSettlementAllowed()` verhindern, dass Sandbox-Ereignisse eine Live-Bestellung in WISECP begleichen (HTTP `200` mit idempotenter Prüfnotiz, ohne Zahlungsbuchung).
  - Abschlussereignisse durchlaufen eine Live-Rückwärtsprüfung (`GET /v1/invoices/{id}` via `InvoiceReverseVerifier`) und `AmountGuard::isSafeToComplete()` unter einer rechnungsbezogenen Sperre.
  - `invoice.paid_late` wird strikt als idempotente `paid_late_noted`-Notiz ohne automatische Gutschrift vermerkt.
- **Geplanter Abgleich:** Rufen Sie `Paymos::runScheduledReconciliation()` per WISECP-Cron auf (600 s Drosselung, 30 s Jitter, 24 h Rückblick, Batch 50), um unbezahlte Rechnungen via `InvoiceReconciler` und offene Erstattungen abzugleichen.

## Erstattungen

Unterstützt serverseitig berechnete `full`- und `overpayment`-Erstattungen (`paid_over`) über `/v1/refunds`, streng zurück an die verifizierte `first_sender`-Adresse der ursprünglichen Einzahlung. Nicht verwaltete Felder (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) werden vor jedem API-Aufruf abgewiesen.

- **Asynchron-sicheres `Paymos::refund()`:** Markiert eine WISECP-Rechnung niemals als erstattet, solange die Paymos-Erstattung `created`, `processing` oder `unknown` ist. Erst nach bestätigtem `completed` (per signiertem `withdrawal.completed`-Webhook oder Cron-Abgleich) bucht `RefundAdapter::applyCompleted()` eine `full`-Erstattung genau einmal in WISECP bzw. fügt bei `overpayment` eine Notiz hinzu (die Rechnung bleibt bezahlt).
- **Erkennung externer Erstattungen:** `RefundDiscovery::page()` erkennt direkt im Paymos-Dashboard oder per API gestartete Erstattungen und prüft vor der lokalen Buchung alle 4 Isolations- und Transaktionsbedingungen.

## Links & Lizenz

- [Dokumentation](https://paymos.io/de/docs/overview)
- [Quellcode & Issues](https://github.com/Paymos-labs/wisecp-paymos)
- [Änderungsprotokoll](CHANGELOG.md)
- [Sicherheitsrichtlinie](SECURITY.md)
- [Support](mailto:support@paymos.io)
- Lizenz: [MIT](LICENSE) — © 2026 Paymos Labs

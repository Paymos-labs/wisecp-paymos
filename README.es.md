# Paymos para WISECP v5

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru.md) | **Español** | [Deutsch](README.de.md) | [Türkçe](README.tr.md)

Módulo oficial de pasarela de pagos Paymos para **WISECP v5**, construido sobre `paymos/php-sdk`.

Acepte **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** y **`XAUT` respaldado por oro** en 13 redes principales mediante Paymos Hosted Checkout. Cuando un depósito se confirma en la cadena, el módulo verifica el webhook firmado, realiza una comprobación inversa en vivo contra la API de Paymos y liquida la factura de WISECP una sola vez para activar automáticamente el aprovisionamiento y las reglas de facturación.

## Requisitos

- WISECP v5
- PHP 8.1, 8.2, 8.3 o 8.4 con las extensiones `curl`, `hash`, `json`, `mbstring`, `openssl` y `pdo`
- Una URL de panel WISECP con **HTTPS** — la conexión sobre HTTP sin cifrar se rechaza
- Una cuenta de Paymos con el proyecto destino seleccionado en el panel de Paymos

No hace falta ejecutar Composer en el servidor de WISECP: el paquete de lanzamiento incluye `paymos/php-sdk` (`^1.14`) en `coremio/modules/Payment/Paymos/vendor/paymos/php-sdk/` y registra su cargador automático con prioridad para que ninguna copia antigua del SDK en el host pueda ocultarlo. Los textos del panel de administración y del checkout están disponibles en 6 idiomas: inglés (`en`), ruso (`ru`), alemán (`de`), español (`es`), turco (`tr`) y chino simplificado (`zh-Hans`).

## Instalación y conexión

1. Descargue el último paquete `paymos-wisecp-vX.Y.Z.zip` desde [GitHub Releases](https://github.com/Paymos-labs/wisecp-paymos/releases/latest).
2. Extraiga el archivo en el directorio raíz de WISECP para obtener esta estructura:

   ```text
   coremio/modules/Payment/Paymos/
     Paymos.php
     config.php
     controllers/settings.php
     lang/{en,ru,de,es,tr,zh-Hans}.php
     src/
     vendor/paymos/php-sdk/
   ```

3. En **WISECP Admin → Ajustes → Facturación → Pasarelas de pago**, active **Paymos**.
4. Abra el proyecto deseado en el panel de Paymos, haga clic en **Conectar Paymos** dentro de los ajustes del módulo Paymos en WISECP y apruebe esta instalación en la pestaña de Paymos.

Todos los comercios instalan el mismo paquete sin credenciales, IDs de proyecto ni secretos embebidos. Una sola aprobación aprovisiona de forma atómica **Sandbox** y **Producción** (Live) y registra la URL de webhook firmada:

```text
https://<your-wisecp-domain>/payment/Paymos/callback_process
```

Una vez conectado, los ajustes muestran únicamente **Conexión** (Conectar / Reconectar / Desconectar) y **Modo** (`Sandbox` o `Producción`), nunca campos manuales de clave API, secreto API, ID de proyecto ni secreto de webhook.

## Almacenamiento cifrado de credenciales

Las credenciales de Sandbox y Producción, junto con el estado temporal del flujo de dispositivo, se sellan en un sobre autenticado **AES-256-GCM** (`Paymos\Plugin\AesGcmEnvelope`) con clave derivada de `Config::get('crypt/system')` (o `CRYPT_KEY`) y AAD específico de la plataforma (`paymos-wisecp-credentials-v1` / `paymos-wisecp-connect-state-v1`), guardado en `paymos_wisecp_settings`. Los secretos se ocultan en registros y volcados de depuración (`Config::redactSecrets()` / `__debugInfo()`) y nunca se escriben en `config.php` ni en HTML.

El módulo aísla su estado en 5 tablas prefijadas (compatibles con `MySQL`/`MariaDB`, `PostgreSQL` y `SQLite`):
- `paymos_wisecp_settings`
- `paymos_wisecp_webhook_events`
- `paymos_wisecp_invoice_snapshots`
- `paymos_wisecp_refund_intents`
- `paymos_wisecp_refund_observations`

## Checkout, webhooks y conciliación

- **Creación de facturas resistente a fallos:** persiste un registro `creating` antes de llamar a `POST /v1/invoices` y reenvía exactamente el mismo `external_order_id`, importe, moneda, `client_id` y `products[]` (mediante `InvoicePresentation::normalizeProducts()`) si se pierde la respuesta.
- **Sustitución fail-closed:** antes de sustituir una factura vencida o modificada, el módulo cierra la factura anterior de Paymos con `InvoiceReplacement::close()`. Si no se puede demostrar que la factura anterior está cerrada, la sustitución se bloquea para revisión manual y se evita el doble pago.
- **Webhooks firmados y aislamiento entre entornos:**
  - Los webhooks entrantes en `/payment/Paymos/callback_process` (y `/payment/Paymos/callback`) se verifican en Sandbox y Producción mediante `MultiEnvironmentWebhookVerifier` (HMAC-SHA256 en tiempo constante, rotación dual `v1=`, ventana de 300 segundos) y se deduplican con reservas protegidas por propietario (`200` en duplicado confirmado, `409` en entrega concurrente, `401` en firma inválida o caducada).
  - `EnvironmentGuard::matchesIsTest()` y `EnvironmentGuard::isSettlementAllowed()` impiden que eventos de Sandbox liquiden pedidos de Producción en WISECP (devolviendo HTTP `200` con nota idempotente de revisión manual y sin abono).
  - Los eventos terminales pasan por verificación inversa en vivo (`GET /v1/invoices/{id}` con `InvoiceReverseVerifier`) y triangulación `AmountGuard::isSafeToComplete()` bajo bloqueo por factura.
  - `invoice.paid_late` se registra estrictamente como nota idempotente `paid_late_noted` sin abono automático.
- **Conciliación programada:** ejecute `Paymos::runScheduledReconciliation()` desde el cron de WISECP (límite de 600 s con 30 s de tolerancia, ventana de 24 h, lotes de 50) para conciliar facturas impagadas mediante `InvoiceReconciler` y reembolsos pendientes o externos.

## Reembolsos

Admite reembolsos calculados en el servidor en modo `full` y `overpayment` (`paid_over`) mediante `/v1/refunds`, devolviendo los fondos estrictamente a la dirección verificada `first_sender` del depósito original. Los campos no gestionados (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) se rechazan antes de cualquier llamada a la API.

- **`Paymos::refund()` seguro para flujos asíncronos:** nunca marca una factura de WISECP como reembolsada mientras el reembolso de Paymos esté en `created`, `processing` o `unknown`. Cuando Paymos confirma `completed` (por webhook `withdrawal.completed` o conciliación programada), `RefundAdapter::applyCompleted()` proyecta el reembolso nativo exactamente una vez para `full` y añade una nota (manteniendo la factura pagada) para `overpayment`.
- **Descubrimiento de reembolsos externos:** `RefundDiscovery::page()` detecta reembolsos iniciados directamente desde el panel de Paymos o la API y aplica las 4 comprobaciones de aislamiento de entorno y paridad de transacción antes de proyectarlos localmente.

## Enlaces y licencia

- [Documentación](https://paymos.io/es/docs/overview)
- [Código fuente e incidencias](https://github.com/Paymos-labs/wisecp-paymos)
- [Historial de cambios](CHANGELOG.md)
- [Política de seguridad](SECURITY.md)
- [Soporte](mailto:support@paymos.io)
- Licencia: [MIT](LICENSE) — © 2026 Paymos Labs

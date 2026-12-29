# Paymos WISECP v5 官方支付模块

[English](README.md) | **简体中文** | [Русский](README.ru.md) | [Español](README.es.md) | [Deutsch](README.de.md) | [Türkçe](README.tr.md)

基于 `paymos/php-sdk` 构建的 **WISECP v5** 官方 Paymos 支付网关模块。

通过 Paymos 托管收银台在 13 条主网上接收 **4 种稳定币（`USDT`、`USDC`、`USD1`、`DAI`）** 以及 **黄金锚定代币 `XAUT`**。链上存款确认后，模块会校验签名 Webhook，向 Paymos API 发起实时反向核验，并精准入账一次 WISECP 账单，自动触发服务开通与计费自动化流程。

## 环境要求

- WISECP v5
- PHP 8.1、8.2、8.3 或 8.4，并启用 `curl`、`hash`、`json`、`mbstring`、`openssl` 和 `pdo` 扩展
- 使用 **HTTPS** 的 WISECP 面板地址——明文 HTTP 连接会被拒绝
- 已注册 Paymos 账户，并在 Paymos 控制台中选中目标项目

无需在 WISECP 服务器上运行 Composer：发行压缩包已将 `paymos/php-sdk`（`^1.14`）内置于 `coremio/modules/Payment/Paymos/vendor/paymos/php-sdk/`，并优先注册扩展自带的自动加载器，防止宿主目录中的旧版 SDK 覆盖它。后台与收银台界面内置 6 种语言：英文（`en`）、俄文（`ru`）、德文（`de`）、西班牙文（`es`）、土耳其文（`tr`）和简体中文（`zh-Hans`）。

## 安装与一键连接

1. 前往 [GitHub Releases](https://github.com/Paymos-labs/wisecp-paymos/releases/latest) 下载最新的 `paymos-wisecp-vX.Y.Z.zip` 安装包。
2. 将压缩包解压到 WISECP 根目录，形成以下目录结构：

   ```text
   coremio/modules/Payment/Paymos/
     Paymos.php
     config.php
     controllers/settings.php
     lang/{en,ru,de,es,tr,zh-Hans}.php
     src/
     vendor/paymos/php-sdk/
   ```

3. 在 **WISECP 后台 → 设置 → 财务 → 支付网关** 中启用 **Paymos**。
4. 在 Paymos 控制台中打开目标项目，随后在 WISECP 的 Paymos 模块设置中点击**连接 Paymos**，并在弹出的 Paymos 授权页批准此安装。

所有商家下载的安装包完全一致，不包含任何预置密钥、项目 ID 或凭据。一次授权即可原子化配置**沙盒**（Sandbox）和**正式模式**（Live）两套环境，并自动注册签名 Webhook 回调地址：

```text
https://<your-wisecp-domain>/payment/Paymos/callback_process
```

连接完成后，模块设置仅显示**连接**（连接 / 重新连接 / 断开连接）和**模式**（`沙盒` 或 `正式模式`），不提供任何手动填写 API 密钥、API Secret、项目 ID 或 Webhook 密钥的字段。

## 密钥加密存储

沙盒与正式环境凭据以及临时设备授权状态均使用认证加密的 **AES-256-GCM** 封装（`Paymos\Plugin\AesGcmEnvelope`）保护，密钥派生自 WISECP 的 `Config::get('crypt/system')`（或 `CRYPT_KEY`），绑定平台专属 AAD（`paymos-wisecp-credentials-v1` / `paymos-wisecp-connect-state-v1`），并存入 `paymos_wisecp_settings` 表。所有密钥在日志和调试输出中均会自动脱敏（`Config::redactSecrets()` / `__debugInfo()`），绝不写入 `config.php` 或 HTML。

模块使用 5 张带前缀的独立数据表（兼容 `MySQL`/`MariaDB`、`PostgreSQL` 和 `SQLite`）：
- `paymos_wisecp_settings`
- `paymos_wisecp_webhook_events`
- `paymos_wisecp_invoice_snapshots`
- `paymos_wisecp_refund_intents`
- `paymos_wisecp_refund_observations`

## 结账、Webhook 与定时对账

- **防崩溃账单创建：** 发送 `POST /v1/invoices` 之前先持久化 `creating` 意图记录；若响应丢失，重试时会以完全相同的 `external_order_id`、金额、币种、`client_id` 和 `products[]`（经 `InvoicePresentation::normalizeProducts()` 规范化）重放，避免重复建单。
- **安全阻断式账单替换（Fail-closed）：** 账单金额、币种或模式变更，或旧账单过期时，先通过 `InvoiceReplacement::close()` 关闭旧 Paymos 账单。如果无法确认旧账单已关闭（已付款、仍可付、不可达或返回 404），系统会阻断替换并转人工审核，防止买家重复支付。
- **签名 Webhook 与跨环境隔离：**
  - 发送至 `/payment/Paymos/callback_process`（及别名 `/payment/Paymos/callback`）的 Webhook 通过 `MultiEnvironmentWebhookVerifier` 在沙盒与正式环境之间统一校验（恒定时间 HMAC-SHA256、双 `v1=` 密钥轮换、300 秒重放窗口），并通过归属围栏式预留去重（已提交重复返回 `200`，并发处理中返回 `409`，签名无效或过期返回 `401`）。
  - `EnvironmentGuard::matchesIsTest()` 与 `EnvironmentGuard::isSettlementAllowed()` 彻底阻断沙盒事件结算正式 WISECP 订单（返回 HTTP `200` 并记录幂等人工审核备注，不入账）。
  - 终态事件通过 `InvoiceReverseVerifier` 执行实时 `GET /v1/invoices/{id}` 反向校验与 `AmountGuard::isSafeToComplete()` 金额三角核验，并在账单级锁保护下仅入账一次。
  - `invoice.paid_late` 仅作为幂等 `paid_late_noted` 备注记录，绝不自动入账。
- **定时对账：** 在 WISECP 定时任务中调用 `Paymos::runScheduledReconciliation()`（每 600 秒限频、30 秒抖动容差、回溯 24 小时、单批 50 笔），通过 `InvoiceReconciler` 同步未付账单及待处理/外部退款。

## 退款

支持通过 Paymos `/v1/refunds` 发起服务端计算金额的 `full`（全额）与 `overpayment`（`paid_over` 多付部分）退款，资金严格退回原始入账记录的已验证 `first_sender` 地址。任何非托管字段（`address`、`destination_address`、`network`、`parts`、`crypto_amount`、`recipient`、`wallet`）均在请求 API 前直接拒绝。

- **异步安全的 `Paymos::refund()`：** 当 Paymos 退款处于 `created`、`processing` 或 `unknown` 状态时，绝不会提前将 WISECP 账单标记为已退款。待 Paymos 确认 `completed`（经签名 `withdrawal.completed` Webhook 或定时对账确认）后，`RefundAdapter::applyCompleted()` 才会对 `full` 退款执行一次原生入账，对 `overpayment` 退款记录备注并保持账单为已付款状态。
- **外部退款发现：** `RefundDiscovery::page()` 自动发现直接在 Paymos 控制台或 API 发起的退款，并在本地投影前强制校验全部 4 项跨环境与交易一致性条件。

## 相关链接与许可证

- [开发文档](https://paymos.io/zh-hans/docs/overview)
- [源码与问题反馈](https://github.com/Paymos-labs/wisecp-paymos)
- [更新日志](CHANGELOG.md)
- [安全策略](SECURITY.md)
- [技术支持](mailto:support@paymos.io)
- 许可证：[MIT](LICENSE) — © 2026 Paymos Labs

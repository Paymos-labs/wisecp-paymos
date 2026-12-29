<?php

/**
 * Paymos Payments for WISECP v5 — Native PaymentGatewayModule Adapter.
 *
 * Built exclusively on paymos/php-sdk with One-Click Connect Paymos,
 * AES-256-GCM encrypted credential storage, crash-safe checkout,
 * reverse-verified webhooks, background reconciliation, and async-safe refunds.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Autoloader.php';
\Paymos\Wisecp\Internal\Autoloader::register();

use Paymos\Client;
use Paymos\Http\TransportInterface;
use Paymos\Plugin\AmountGuard;
use Paymos\Webhook\WebhookEvent;
use Paymos\Wisecp\Internal\CallbackProcessor;
use Paymos\Wisecp\Internal\CheckoutService;
use Paymos\Wisecp\Internal\Config;
use Paymos\Wisecp\Internal\ConnectHandler;
use Paymos\Wisecp\Internal\CredentialStore;
use Paymos\Wisecp\Internal\DbDriverInterface;
use Paymos\Wisecp\Internal\PdoDbDriver;
use Paymos\Wisecp\Internal\PdoEventStore;
use Paymos\Wisecp\Internal\Reconciler;
use Paymos\Wisecp\Internal\RefundAdapter;
use Paymos\Wisecp\Internal\RefundIntentStore;
use Paymos\Wisecp\Internal\SnapshotStore;
use Paymos\Wisecp\Internal\Translation;

/**
 * Native WISECP v5 Paymos Payment Gateway Module.
 */
class Paymos extends PaymentGatewayModule
{
    public const CALLBACK_PATH = '/payment/Paymos/callback_process';
    private const MAX_WEBHOOK_BODY_BYTES = 1048576;

    public $name = 'Paymos';
    public $config = [];
    public $lang = [];
    public $checkout = [];
    public $clientInfo = [];
    public $links = [];

    private ?DbDriverInterface $dbDriver = null;
    private ?TransportInterface $transport = null;

    /** @var callable|null */
    private $keyProvider = null;

    /** @var callable|null */
    private $previousKeysProvider = null;

    /** @var callable|null */
    private $clock = null;

    /** @var callable|null */
    private $logger = null;

    /** @var callable|null */
    private $adminAuthorizer = null;

    /** @var callable|null */
    private $csrfVerifier = null;

    /** @var callable|null */
    private $billingInvoiceLoader = null;

    /** @var callable|null */
    private $paymentApplier = null;

    /** @var callable|null */
    private $refundNativeHandler = null;

    private ?string $sourceUrlOverride = null;
    private ?string $connectBaseUrlOverride = null;
    private ?string $localeOverride = null;

    /** @var list<array{platform_ref: string, note: string, context: array<string, mixed>}> */
    private array $recordedNotes = [];

    public function __construct(
        ?DbDriverInterface $dbDriver = null,
        ?TransportInterface $transport = null,
        ?callable $clock = null
    ) {
        if (method_exists(get_parent_class($this) ?: '', '__construct')) {
            parent::__construct();
        }

        $this->name = __CLASS__;
        if (!is_array($this->config) || $this->config === []) {
            $loadedConfig = require __DIR__ . DIRECTORY_SEPARATOR . 'config.php';
            $this->config = is_array($loadedConfig) ? $loadedConfig : [];
        }
        if (!is_array($this->lang) || $this->lang === []) {
            $this->lang = $this->loadLanguage();
        }

        $this->dbDriver = $dbDriver;
        $this->transport = $transport;
        $this->clock = $clock;
    }

    /**
     * @param array<string, mixed> $config
     */
    public function setConfig(array $config): void
    {
        $this->config = $config;
    }

    public function setDbDriver(DbDriverInterface $dbDriver): self
    {
        $this->dbDriver = $dbDriver;

        return $this;
    }

    public function setTransport(TransportInterface $transport): self
    {
        $this->transport = $transport;

        return $this;
    }

    public function setKeyProvider(callable $keyProvider): self
    {
        $this->keyProvider = $keyProvider;

        return $this;
    }

    public function setPreviousKeysProvider(callable $previousKeysProvider): self
    {
        $this->previousKeysProvider = $previousKeysProvider;

        return $this;
    }

    public function setConnectBaseUrlOverride(?string $connectBaseUrl): self
    {
        $this->connectBaseUrlOverride = $connectBaseUrl;

        return $this;
    }

    public function setSourceUrlOverride(?string $sourceUrl): self
    {
        $this->sourceUrlOverride = $sourceUrl;

        return $this;
    }

    public function setClock(callable $clock): self
    {
        $this->clock = $clock;

        return $this;
    }

    public function setLogger(callable $logger): self
    {
        $this->logger = $logger;

        return $this;
    }

    public function setAdminAuthorizer(callable $authorizer): self
    {
        $this->adminAuthorizer = $authorizer;

        return $this;
    }

    public function setCsrfVerifier(callable $verifier): self
    {
        $this->csrfVerifier = $verifier;

        return $this;
    }

    public function setBillingInvoiceLoader(callable $loader): self
    {
        $this->billingInvoiceLoader = $loader;

        return $this;
    }

    public function setPaymentApplier(callable $applier): self
    {
        $this->paymentApplier = $applier;

        return $this;
    }

    public function setRefundNativeHandler(callable $handler): self
    {
        $this->refundNativeHandler = $handler;

        return $this;
    }

    public function setLocaleOverride(?string $locale): self
    {
        $this->localeOverride = $locale;
        $this->lang = $this->loadLanguage($locale);

        return $this;
    }

    /**
     * @return list<array{platform_ref: string, note: string, context: array<string, mixed>}>
     */
    public function getRecordedNotes(): array
    {
        return $this->recordedNotes;
    }

    public function getCredentialStore(): CredentialStore
    {
        return $this->makeCredentialStore();
    }

    public function getSnapshotStore(): SnapshotStore
    {
        return $this->makeSnapshotStore();
    }

    public function getRefundIntentStore(): RefundIntentStore
    {
        return $this->makeRefundIntentStore();
    }

    /**
     * @return array<string, mixed>
     */
    public function loadLanguage(?string $locale = null): array
    {
        return Translation::rawCatalog(Translation::resolveLocale($locale ?? $this->localeOverride));
    }

    public function getActiveMode(): string
    {
        $settings = $this->settings();
        $mode = strtolower(trim((string) ($settings['mode'] ?? Config::ENV_SANDBOX)));

        return $mode === Config::ENV_LIVE ? Config::ENV_LIVE : Config::ENV_SANDBOX;
    }

    public function isSandbox(): bool
    {
        return $this->getActiveMode() === Config::ENV_SANDBOX;
    }

    public function get_webhook_url(): string
    {
        if (isset($this->links['callback']) && is_string($this->links['callback']) && trim($this->links['callback']) !== '') {
            return trim($this->links['callback']);
        }

        return self::CALLBACK_PATH;
    }

    /**
     * Connect-only WISECP admin configuration fields.
     * ZERO manual API Key, API Secret, Project ID, or Webhook Secret fields.
     *
     * @return array<string, array<string, mixed>>
     */
    public function config_fields(): array
    {
        $locale = $this->resolveLocale();
        $connected = false;
        try {
            $connected = $this->makeCredentialStore()->loadCredentials() !== [];
        } catch (\Throwable $e) {
            $connected = false;
        }

        return [
            'paymos_connect' => [
                'type'        => 'html',
                'label'       => Translation::text('config_connection_label', $locale),
                'connected'   => $connected,
                'webhook_url' => $this->get_webhook_url(),
                'content'     => $this->renderConnectHtml($connected, $locale),
            ],
            'mode' => [
                'type'        => 'select',
                'label'       => Translation::text('config_mode_label', $locale),
                'description' => Translation::text('config_mode_description', $locale),
                'options'     => [
                    Config::ENV_SANDBOX => Translation::text('config_mode_sandbox', $locale),
                    Config::ENV_LIVE    => Translation::text('config_mode_live', $locale),
                ],
                'value'       => $this->getActiveMode(),
            ],
        ];
    }

    /**
     * Create or safely reuse/replace a Paymos Hosted Checkout invoice and render redirect HTML.
     *
     * @param array<string, mixed> $params
     */
    public function payment_area(array $params = []): string
    {
        $locale = $this->resolveLocale();
        $source = array_merge(is_array($this->checkout) ? $this->checkout : [], $params);

        try {
            $config = $this->loadActiveConfig();
            $orderId = $this->extractOrderId($source);
            $currency = $this->resolveCurrencyCode($source['currency'] ?? ($source['cid'] ?? ''));
            $amount = AmountGuard::normalizeDecimal($source['amount'] ?? null);
            if ($amount === null || $amount === '0' || $amount[0] === '-') {
                throw new \InvalidArgumentException('WISECP invoice amount must be a positive decimal.');
            }

            $items = [];
            if (isset($source['products']) && is_iterable($source['products'])) {
                $items = $source['products'];
            } elseif (isset($source['items']) && is_iterable($source['items'])) {
                $items = $source['items'];
            }

            $checkout = new CheckoutService(
                $config,
                $this->makeSnapshotStore(),
                $this->makeClientFactory(),
                $this->resolveClock(),
                $this->resolveLogger()
            );

            $result = $checkout->createCheckout([
                'platform_ref'  => $orderId,
                'amount'        => $amount,
                'invoice_total' => $source['invoice_total'] ?? null,
                'currency'      => $currency,
                'client_id'     => $this->extractClientId($source),
                'items'         => $items,
                'locale'        => $locale,
            ]);

            $paymentUrl = $this->assertSafePaymentUrl($result['payment_url']);

            return $this->renderRedirectHtml($paymentUrl, $locale);
        } catch (\Throwable $e) {
            ($this->resolveLogger())('warning', 'Paymos checkout failed: ' . Config::redactSecrets($e->getMessage()), []);
            $safeNotice = CheckoutService::safeFailureMessage($e, $locale);

            return '<div class="paymos-payment-error" role="alert">'
                . htmlspecialchars($safeNotice, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
                . '</div>';
        }
    }

    /**
     * Process an incoming signed Paymos webhook on /payment/Paymos/callback_process.
     *
     * @param array{
     *   method?: string,
     *   headers?: array<int|string, mixed>,
     *   raw_body?: string,
     *   emit_http?: bool,
     *   now?: int
     * }|null $requestOverride
     * @return array{
     *   status: int,
     *   headers: array<string, string>,
     *   body: string,
     *   data: array<string, mixed>,
     *   duplicate: bool
     * }
     */
    public function callback_process(?array $requestOverride = null): array
    {
        $method = strtoupper(trim((string) ($requestOverride['method'] ?? ($_SERVER['REQUEST_METHOD'] ?? 'GET'))));
        $emitHttp = $requestOverride !== null
            ? (bool) ($requestOverride['emit_http'] ?? false)
            : true;

        if ($method !== 'POST') {
            return $this->emitWebhookResponse(
                405,
                ['error' => 'method_not_allowed'],
                false,
                $emitHttp,
                ['Allow' => 'POST']
            );
        }

        if ($requestOverride !== null && array_key_exists('raw_body', $requestOverride)) {
            $rawBody = (string) $requestOverride['raw_body'];
            if (strlen($rawBody) > self::MAX_WEBHOOK_BODY_BYTES) {
                return $this->emitWebhookResponse(413, ['error' => 'payload_too_large'], false, $emitHttp);
            }
        } else {
            $rawBody = self::readPhpInputBounded(self::MAX_WEBHOOK_BODY_BYTES);
            if ($rawBody === null) {
                return $this->emitWebhookResponse(413, ['error' => 'payload_too_large'], false, $emitHttp);
            }
        }

        $headers = $requestOverride['headers'] ?? self::collectRequestHeaders();
        $signatureHeader = self::extractHeader($headers, 'X-Webhook-Signature');

        try {
            $config = $this->loadWebhookConfig();
        } catch (\Throwable $e) {
            return $this->emitWebhookResponse(500, ['error' => 'configuration_error'], false, $emitHttp);
        }

        $now = isset($requestOverride['now']) && is_int($requestOverride['now'])
            ? $requestOverride['now']
            : ($this->resolveClock())();

        $processor = $this->makeCallbackProcessor($config);
        $result = $processor->handle(
            $rawBody,
            $signatureHeader,
            $this->makeBillingInvoiceLoader(),
            $this->makePaymentApplier(),
            $this->makeNoteRecorder(),
            $now
        );

        return $this->emitWebhookResponse(
            $result['status'],
            $result['body'],
            $result['duplicate'],
            $emitHttp
        );
    }

    /**
     * Alias for callback_process() for WISECP installations routed to /payment/Paymos/callback.
     *
     * @param array<string, mixed>|null $requestOverride
     * @return array<string, mixed>
     */
    public function callback(?array $requestOverride = null): array
    {
        return $this->callback_process($requestOverride);
    }

    /**
     * Async-safe WISECP native refund entrypoint.
     * Never reports successful or debits WISECP locally while Paymos refund is pending/processing/unknown.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function refund(array $params = []): array
    {
        $locale = $this->resolveLocale();
        $authError = $this->enforceAdminAuth($params, 'refunds', false);
        if ($authError !== null) {
            return [
                'status'    => 'error',
                'completed' => false,
                'reason'    => 'refund_admin_access_denied',
                'message'   => Translation::text('settings_access_denied', $locale),
            ];
        }

        try {
            $config = $this->loadWebhookConfig();
            $adapter = $this->makeRefundAdapter($config, static function (): void {
            });

            return $adapter->nativeRefund($params, $locale);
        } catch (\Throwable $e) {
            $reason = Config::redactSecrets($e->getMessage());
            $message = Translation::text('refund_failed', $locale);
            if ($reason === 'refund_reconnect_required') {
                $message .= ' ' . Translation::text('refund_reconnect_hint', $locale);
            }

            return [
                'status'    => 'error',
                'completed' => false,
                'reason'    => $reason,
                'message'   => $message,
            ];
        }
    }

    /**
     * Protected admin action: start One-Click Connect Paymos device flow.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function connectStart(array $request = []): array
    {
        $authError = $this->enforceAdminAuth($request, 'connect', true);
        if ($authError !== null) {
            return $authError;
        }

        $locale = $this->resolveLocale();
        try {
            $handler = new ConnectHandler(
                $this->makeCredentialStore(),
                $this->transport,
                static function (): void {
                },
                $this->connectBaseUrlOverride ?? ConnectHandler::CONNECT_BASE_URL
            );
            $sourceUrl = $this->resolveSourceUrl($request);
            $returnUrl = isset($request['return_url']) && is_string($request['return_url']) ? trim($request['return_url']) : '';
            $data = $handler->start($sourceUrl, $returnUrl);

            return ['status' => 200, 'body' => $data];
        } catch (\InvalidArgumentException $e) {
            return ['status' => 400, 'body' => ['error' => Translation::text('connect_https_required', $locale)]];
        } catch (\Throwable $e) {
            return ['status' => 400, 'body' => ['error' => Translation::text('connect_failed', $locale)]];
        }
    }

    /**
     * Protected admin action: poll One-Click Connect Paymos device authorization.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function connectPoll(array $request = []): array
    {
        $authError = $this->enforceAdminAuth($request, 'connect', true);
        if ($authError !== null) {
            return $authError;
        }

        $locale = $this->resolveLocale();
        try {
            $handler = new ConnectHandler(
                $this->makeCredentialStore(),
                $this->transport,
                static function (): void {
                },
                $this->connectBaseUrlOverride ?? ConnectHandler::CONNECT_BASE_URL
            );
            $sourceUrl = $this->resolveSourceUrl($request);
            $data = $handler->poll($sourceUrl);

            return ['status' => 200, 'body' => $data];
        } catch (\InvalidArgumentException $e) {
            return ['status' => 400, 'body' => ['error' => Translation::text('connect_https_required', $locale)]];
        } catch (\Throwable $e) {
            return ['status' => 400, 'body' => ['error' => Config::redactSecrets($e->getMessage())]];
        }
    }

    /**
     * Protected admin action: disconnect Paymos and purge encrypted credentials.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function connectDisconnect(array $request = []): array
    {
        $authError = $this->enforceAdminAuth($request, 'connect', true);
        if ($authError !== null) {
            return $authError;
        }

        try {
            $this->makeCredentialStore()->clearCredentials();

            return ['status' => 200, 'body' => ['status' => 'disconnected']];
        } catch (\Throwable $e) {
            return ['status' => 500, 'body' => ['error' => Translation::text('connect_failed', $this->resolveLocale())]];
        }
    }

    /**
     * Protected admin read-only view model for the Paymos refunds panel on a WISECP invoice.
     *
     * @param int|string           $invoiceId
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function refundPanel(int|string $invoiceId, array $request = []): array
    {
        $authError = $this->enforceAdminAuth($request, 'refunds', false);
        if ($authError !== null) {
            return $authError;
        }

        try {
            $config = $this->loadWebhookConfig();
            $adapter = $this->makeRefundAdapter($config, static function (): void {
            });

            return ['status' => 200, 'body' => $adapter->panel($invoiceId, $this->resolveLocale())];
        } catch (\Throwable $e) {
            return [
                'status' => 400,
                'body' => [
                    'message' => Translation::text('refund_failed', $this->resolveLocale()),
                    'reason'  => Config::redactSecrets($e->getMessage()),
                ],
            ];
        }
    }

    /**
     * Protected admin action: submit a managed full or overpayment refund.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function refundSubmit(array $request = []): array
    {
        $authError = $this->enforceAdminAuth($request, 'refunds', true);
        if ($authError !== null) {
            return $authError;
        }

        $locale = $this->resolveLocale();
        try {
            $config = $this->loadWebhookConfig();
            $adapter = $this->makeRefundAdapter($config, static function (): void {
            });
            $payload = isset($request['input']) && is_array($request['input']) ? $request['input'] : $request;
            unset($payload['csrf_token'], $payload['_token'], $payload['session_csrf_token'], $payload['headers'], $payload['action']);

            $intent = $adapter->submit($payload);

            return [
                'status' => 200,
                'body' => [
                    'operation_id'     => $intent->operationId(),
                    'withdrawal_id'    => $intent->withdrawalId(),
                    'cash_state'       => $intent->cashState(),
                    'projection_state' => $intent->projectionState(),
                    'review_reason'    => $intent->toArray()['review_reason'],
                ],
            ];
        } catch (\Throwable $e) {
            $reason = Config::redactSecrets($e->getMessage());
            $message = Translation::text('refund_failed', $locale);
            if ($reason === 'refund_reconnect_required') {
                $message .= ' ' . Translation::text('refund_reconnect_hint', $locale);
            }

            return [
                'status' => 409,
                'body' => [
                    'message' => $message,
                    'reason'  => $reason,
                ],
            ];
        }
    }

    /**
     * Protected admin action: reconcile status of a refund operation via fresh signed GETs.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function refundCheck(array $request = []): array
    {
        $authError = $this->enforceAdminAuth($request, 'refunds', true);
        if ($authError !== null) {
            return $authError;
        }

        $operationId = isset($request['operation_id']) && is_scalar($request['operation_id'])
            ? trim((string) $request['operation_id'])
            : '';
        if ($operationId === '') {
            return ['status' => 400, 'body' => ['message' => 'operation_id is required.']];
        }

        try {
            $config = $this->loadWebhookConfig();
            $adapter = $this->makeRefundAdapter($config, static function (): void {
            });
            $action = $adapter->reconcile($operationId);

            return ['status' => 200, 'body' => ['ok' => true, 'action' => $action]];
        } catch (\Throwable $e) {
            return [
                'status' => 409,
                'body' => [
                    'message' => Translation::text('refund_failed', $this->resolveLocale()),
                    'reason'  => Config::redactSecrets($e->getMessage()),
                ],
            ];
        }
    }

    /**
     * Scheduled invoice + refund reconciliation sweep (intended for WISECP cron).
     *
     * @return array{invoices: int, refunds: int}
     */
    public function runScheduledReconciliation(bool $force = false): array
    {
        $config = $this->loadWebhookConfig();
        $credentialStore = $this->makeCredentialStore();
        $snapshots = $this->makeSnapshotStore();
        $processor = $this->makeCallbackProcessor($config);

        $reconciler = new Reconciler(
            $config,
            $credentialStore,
            $snapshots,
            $processor,
            $this->makeClientFactory(),
            $this->resolveClock(),
            $this->resolveLogger()
        );

        $invoicesApplied = $reconciler->run(
            $this->makeBillingInvoiceLoader(),
            $this->makePaymentApplier(),
            $this->makeNoteRecorder(),
            $force
        );

        $refundAdapter = $this->makeRefundAdapter($config, static function (): void {
        });
        $refundsChecked = $refundAdapter->run(($this->resolveClock())());

        return [
            'invoices' => $invoicesApplied,
            'refunds'  => $refundsChecked,
        ];
    }

    /**
     * Enforce admin authorization + CSRF verification for privileged actions.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}|null
     */
    public function enforceAdminAuth(array $request, string $capability, bool $requireCsrf): ?array
    {
        $locale = $this->resolveLocale();

        if ($this->adminAuthorizer !== null) {
            try {
                $allowed = ($this->adminAuthorizer)($request, $capability);
                if ($allowed === false) {
                    return [
                        'status' => 403,
                        'body'   => [
                            'error'   => 'forbidden',
                            'message' => Translation::text('settings_access_denied', $locale),
                        ],
                    ];
                }
            } catch (\Throwable $e) {
                return [
                    'status' => 403,
                    'body'   => [
                        'error'   => 'forbidden',
                        'message' => Translation::text('settings_access_denied', $locale),
                    ],
                ];
            }
        } elseif (!$this->isWisecpAdminAuthenticated()) {
            return [
                'status' => 403,
                'body'   => [
                    'error'   => 'forbidden',
                    'message' => Translation::text('settings_access_denied', $locale),
                ],
            ];
        }

        if ($requireCsrf && !$this->hasValidCsrfToken($request)) {
            return [
                'status' => 419,
                'body'   => [
                    'error'   => 'csrf_token_mismatch',
                    'message' => Translation::text('settings_csrf_mismatch', $locale),
                ],
            ];
        }

        return null;
    }

    /**
     * @return array<string, mixed>
     */
    private function settings(): array
    {
        return isset($this->config['settings']) && is_array($this->config['settings'])
            ? $this->config['settings']
            : [];
    }

    private function loadActiveConfig(): Config
    {
        return Config::fromSettings(
            ['mode' => $this->getActiveMode()],
            $this->makeCredentialStore()->loadCredentials()
        );
    }

    private function loadWebhookConfig(): Config
    {
        return Config::forWebhook(
            ['mode' => $this->getActiveMode()],
            $this->makeCredentialStore()->loadCredentials()
        );
    }

    private function resolveDbDriver(): DbDriverInterface
    {
        if ($this->dbDriver === null) {
            $this->dbDriver = PdoDbDriver::fromWisecp();
        }

        return $this->dbDriver;
    }

    private function makeCredentialStore(): CredentialStore
    {
        return new CredentialStore(
            $this->resolveDbDriver(),
            $this->keyProvider,
            $this->resolveClock(),
            $this->previousKeysProvider
        );
    }

    private function makeSnapshotStore(): SnapshotStore
    {
        return new SnapshotStore(
            $this->resolveDbDriver(),
            $this->resolveClock()
        );
    }

    private function makeRefundIntentStore(): RefundIntentStore
    {
        return new RefundIntentStore(
            $this->resolveDbDriver(),
            $this->makeCredentialStore(),
            $this->resolveClock()
        );
    }

    private function makeCallbackProcessor(Config $config): CallbackProcessor
    {
        $eventStore = new PdoEventStore($this->resolveDbDriver(), $this->resolveClock());
        $refundHandler = function (WebhookEvent $event, string $environment) use ($config): void {
            $adapter = $this->makeRefundAdapter($config, static function (): void {
            });
            $adapter->callback($event, $environment);
        };

        return new CallbackProcessor(
            $config,
            $this->makeSnapshotStore(),
            $eventStore,
            $this->makeClientFactory(),
            $refundHandler,
            $this->resolveLogger()
        );
    }

    private function makeRefundAdapter(Config $config, ?callable $authorize = null): RefundAdapter
    {
        return new RefundAdapter(
            $config,
            $this->makeCredentialStore(),
            $this->makeSnapshotStore(),
            $this->makeRefundIntentStore(),
            $this->makeClientFactory(),
            $this->refundNativeHandler,
            $authorize,
            $this->resolveClock(),
            $this->resolveLogger()
        );
    }

    private function makeClientFactory(): callable
    {
        $transport = $this->transport;

        return static function (string $environment, Config $config) use ($transport): Client {
            return new Client($config->clientConfig($environment), $transport);
        };
    }

    private function makeBillingInvoiceLoader(): callable
    {
        if ($this->billingInvoiceLoader !== null) {
            return $this->billingInvoiceLoader;
        }

        return function (string $platformRef): ?array {
            if (class_exists('\\Transactions', false) && method_exists('\\Transactions', 'find')) {
                $found = \Transactions::find($platformRef);
                if (!is_array($found)) {
                    return null;
                }
                $status = strtolower(trim((string) ($found['status'] ?? 'pending')));
                $txIds = [];
                if (isset($found['transaction_ids']) && is_array($found['transaction_ids'])) {
                    foreach ($found['transaction_ids'] as $id) {
                        if (is_scalar($id) && trim((string) $id) !== '') {
                            $txIds[] = trim((string) $id);
                        }
                    }
                } elseif (isset($found['transaction_id']) && is_scalar($found['transaction_id']) && trim((string) $found['transaction_id']) !== '') {
                    $txIds[] = trim((string) $found['transaction_id']);
                }

                return [
                    'id'              => (string) ($found['id'] ?? $platformRef),
                    'amount'          => (string) ($found['amount'] ?? ''),
                    'currency'        => strtoupper(trim((string) ($found['currency'] ?? ''))),
                    'status'          => $status,
                    'is_paid'         => !empty($found['is_paid']) || $status === 'paid',
                    'transaction_ids' => $txIds,
                ];
            }

            $snapshot = $this->makeSnapshotStore()->findLatestForPlatformRef($platformRef);
            if ($snapshot === null) {
                return null;
            }
            $isPaid = in_array(strtolower((string) ($snapshot['status'] ?? '')), ['paid', 'paid_over'], true);

            return [
                'id'              => $platformRef,
                'amount'          => (string) ($snapshot['amount'] ?? ''),
                'currency'        => strtoupper(trim((string) ($snapshot['currency'] ?? ''))),
                'status'          => $isPaid ? 'paid' : 'pending',
                'is_paid'         => $isPaid,
                'transaction_ids' => !empty($snapshot['transaction_id']) ? [(string) $snapshot['transaction_id']] : [],
            ];
        };
    }

    private function makePaymentApplier(): callable
    {
        if ($this->paymentApplier !== null) {
            return $this->paymentApplier;
        }

        return static function (string $platformRef, string $amount, string $transactionId, array $eventData): void {
            if (class_exists('\\Transactions', false) && method_exists('\\Transactions', 'successful')) {
                \Transactions::successful($platformRef, [
                    'transaction_id' => $transactionId,
                    'invoice_id'     => (string) ($eventData['invoice_id'] ?? ''),
                    'amount'         => $amount,
                    'currency'       => (string) ($eventData['order']['currency'] ?? ''),
                    'status'         => (string) ($eventData['status'] ?? 'paid'),
                    'is_test'        => (bool) ($eventData['is_test'] ?? false),
                ]);
            }
        };
    }

    private function makeNoteRecorder(): callable
    {
        return function (string $platformRef, string $note, array $context): void {
            $safeNote = Config::redactSecrets($note);
            $this->recordedNotes[] = [
                'platform_ref' => $platformRef,
                'note'         => $safeNote,
                'context'      => $context,
            ];
            if (class_exists('\\Transactions', false) && method_exists('\\Transactions', 'addNote')) {
                \Transactions::addNote($platformRef, $safeNote);
            }
            $level = ($context['severity'] ?? '') === 'warning' ? 'warning' : 'info';
            ($this->resolveLogger())($level, $safeNote, $context);
        };
    }

    private function resolveClock(): callable
    {
        return $this->clock ?: static fn (): int => time();
    }

    private function resolveLogger(): callable
    {
        return $this->logger ?: static function (string $level, string $message, array $context): void {
        };
    }

    private function resolveLocale(): string
    {
        return Translation::resolveLocale($this->localeOverride);
    }

    /**
     * @param array<string, mixed> $request
     */
    private function resolveSourceUrl(array $request): string
    {
        if ($this->sourceUrlOverride !== null && trim($this->sourceUrlOverride) !== '') {
            return trim($this->sourceUrlOverride);
        }
        if (isset($request['source_url']) && is_string($request['source_url']) && trim($request['source_url']) !== '') {
            return trim($request['source_url']);
        }
        if (defined('APP_URL') && is_string(constant('APP_URL')) && trim((string) constant('APP_URL')) !== '') {
            return trim((string) constant('APP_URL'));
        }
        if (class_exists('\\Config', false) && method_exists('\\Config', 'get')) {
            $url = \Config::get('general/url');
            if (is_string($url) && trim($url) !== '') {
                return trim($url);
            }
        }
        if (isset($_SERVER['HTTP_HOST']) && is_string($_SERVER['HTTP_HOST']) && trim($_SERVER['HTTP_HOST']) !== '') {
            $scheme = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') ? 'https' : 'http';
            return $scheme . '://' . trim($_SERVER['HTTP_HOST']);
        }

        return '';
    }

    private function isWisecpAdminAuthenticated(): bool
    {
        if (class_exists('\\UserManager', false) && method_exists('\\UserManager', 'LoginCheck')) {
            try {
                if (\UserManager::LoginCheck('admin') === true) {
                    return true;
                }
            } catch (\Throwable $e) {
                return false;
            }
        }
        if (class_exists('\\Admin', false) && property_exists('\\Admin', 'user') && !empty(\Admin::$user)) {
            return true;
        }
        if (isset($_SESSION) && is_array($_SESSION) && !empty($_SESSION['admin_id'])) {
            return true;
        }

        return false;
    }

    /**
     * @param array<string, mixed> $request
     */
    private function hasValidCsrfToken(array $request): bool
    {
        if ($this->csrfVerifier !== null) {
            return ($this->csrfVerifier)($request) === true;
        }

        $expected = '';
        if (isset($_SESSION) && is_array($_SESSION)) {
            foreach (['csrf_token', '_token', 'token'] as $sessionKey) {
                if (isset($_SESSION[$sessionKey]) && is_string($_SESSION[$sessionKey]) && trim($_SESSION[$sessionKey]) !== '') {
                    $expected = trim($_SESSION[$sessionKey]);
                    break;
                }
            }
        }

        if ($expected === '') {
            return false;
        }

        $provided = '';
        foreach (['csrf_token', '_token'] as $key) {
            if (isset($request[$key]) && is_string($request[$key]) && trim($request[$key]) !== '') {
                $provided = trim($request[$key]);
                break;
            }
        }
        if ($provided === '' && isset($request['headers']) && is_array($request['headers'])) {
            $provided = self::extractHeader($request['headers'], 'X-CSRF-Token');
        }
        if ($provided === '' && isset($_SERVER['HTTP_X_CSRF_TOKEN']) && is_string($_SERVER['HTTP_X_CSRF_TOKEN'])) {
            $provided = trim($_SERVER['HTTP_X_CSRF_TOKEN']);
        }

        return $provided !== '' && hash_equals($expected, $provided);
    }

    /**
     * @param array<string, mixed> $source
     */
    private function extractOrderId(array $source): string
    {
        foreach (['checkout_id', 'order_id', 'invoice_id', 'id'] as $candidate) {
            if (isset($source[$candidate]) && (is_string($source[$candidate]) || is_int($source[$candidate]))) {
                $clean = trim((string) $source[$candidate]);
                if ($clean !== '') {
                    return $clean;
                }
            }
        }

        throw new \InvalidArgumentException('WISECP checkout_id is required to create a Paymos invoice.');
    }

    /**
     * @param array<string, mixed> $source
     */
    private function extractClientId(array $source): ?string
    {
        foreach (['client_id', 'user_id'] as $key) {
            if (isset($source[$key]) && (is_string($source[$key]) || is_int($source[$key]))) {
                $val = trim((string) $source[$key]);
                if ($val !== '' && $val !== '0' && !str_contains($val, '@')) {
                    return 'wisecp-client-' . $val;
                }
            }
        }
        if (isset($this->clientInfo['id']) && (is_string($this->clientInfo['id']) || is_int($this->clientInfo['id']))) {
            $val = trim((string) $this->clientInfo['id']);
            if ($val !== '' && $val !== '0' && !str_contains($val, '@')) {
                return 'wisecp-client-' . $val;
            }
        }

        return null;
    }

    private function resolveCurrencyCode(mixed $currency): string
    {
        if (is_int($currency) || (is_string($currency) && ctype_digit(trim($currency)))) {
            $cid = (int) $currency;
            if (class_exists('\\Money', false) && method_exists('\\Money', 'Currency')) {
                $resolved = \Money::Currency($cid);
                if (is_array($resolved) && isset($resolved['code']) && is_string($resolved['code'])) {
                    return strtoupper(trim($resolved['code']));
                }
                if (is_string($resolved) && trim($resolved) !== '') {
                    return strtoupper(trim($resolved));
                }
            }
        }

        if (is_string($currency) && trim($currency) !== '') {
            return strtoupper(trim($currency));
        }

        throw new \InvalidArgumentException('Invoice currency code is required.');
    }

    private function assertSafePaymentUrl(string $url): string
    {
        $trimmed = trim($url);
        $parts = parse_url($trimmed);
        if (
            $trimmed === ''
            || filter_var($trimmed, FILTER_VALIDATE_URL) === false
            || !is_array($parts)
            || strtolower((string) ($parts['scheme'] ?? '')) !== 'https'
            || trim((string) ($parts['host'] ?? '')) === ''
        ) {
            throw new \RuntimeException('Paymos returned an invalid payment_url.');
        }

        return $trimmed;
    }

    private function renderRedirectHtml(string $paymentUrl, string $locale): string
    {
        $escapedUrl = htmlspecialchars($paymentUrl, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $buttonText = htmlspecialchars(Translation::text('pay-button', $locale), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $noticeText = htmlspecialchars(Translation::text('redirect-notice', $locale), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        return '<div class="paymos-payment-area">'
            . '<p>' . $noticeText . '</p>'
            . '<a class="paymos-checkout-button" href="' . $escapedUrl . '" rel="noopener noreferrer">' . $buttonText . '</a>'
            . '</div>';
    }

    private function renderConnectHtml(bool $connected, string $locale): string
    {
        $statusText = htmlspecialchars(
            Translation::text($connected ? 'config_connection_connected' : 'config_connection_disconnected', $locale),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
        $buttonText = htmlspecialchars(
            Translation::text($connected ? 'connect_reconnect_button' : 'connect_button', $locale),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
        $disconnectText = htmlspecialchars(Translation::text('connect_disconnect_button', $locale), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $callbackLabel = htmlspecialchars(Translation::text('connect_callback_label', $locale), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $webhookUrl = htmlspecialchars($this->get_webhook_url(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $disconnectButton = $connected
            ? ' <button type="button" id="paymos-disconnect-button" data-action="connect_disconnect">' . $disconnectText . '</button>'
            : '';

        return '<div id="paymos-connect-panel">'
            . '<p class="paymos-connect-status">' . $statusText . '</p>'
            . '<p class="paymos-webhook-endpoint">' . $callbackLabel . ' <code>' . $webhookUrl . '</code></p>'
            . '<button type="button" id="paymos-connect-button" data-action="connect_start">' . $buttonText . '</button>'
            . $disconnectButton
            . '<div id="paymos-connect-feedback"></div>'
            . '</div>';
    }

    /**
     * @param array<string, mixed>  $data
     * @param array<string, string> $extraHeaders
     * @return array{status: int, headers: array<string, string>, body: string, data: array<string, mixed>, duplicate: bool}
     */
    private function emitWebhookResponse(
        int $status,
        array $data,
        bool $duplicate,
        bool $emitHttp,
        array $extraHeaders = []
    ): array {
        $headers = array_merge(['Content-Type' => 'application/json; charset=utf-8'], $extraHeaders);
        $encoded = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $body = is_string($encoded) ? $encoded : '{}';

        if ($emitHttp) {
            http_response_code($status);
            if (!headers_sent()) {
                foreach ($headers as $name => $value) {
                    header($name . ': ' . $value, true);
                }
            }
            echo $body;
        }

        return [
            'status'    => $status,
            'headers'   => $headers,
            'body'      => $body,
            'data'      => $data,
            'duplicate' => $duplicate,
        ];
    }

    /**
     * @return array<string, string>
     */
    private static function collectRequestHeaders(): array
    {
        $headers = [];
        if (function_exists('getallheaders')) {
            $raw = getallheaders();
            if (is_array($raw)) {
                foreach ($raw as $key => $value) {
                    if (is_string($key) && is_scalar($value)) {
                        $headers[$key] = trim((string) $value);
                    }
                }
            }
        }

        foreach ($_SERVER as $key => $value) {
            if (!is_string($key) || !is_scalar($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $name = str_replace('_', '-', substr($key, 5));
                if (!isset($headers[$name])) {
                    $headers[$name] = trim((string) $value);
                }
            }
        }

        return $headers;
    }

    /**
     * @param array<int|string, mixed> $headers
     */
    private static function extractHeader(array $headers, string $target): string
    {
        $needle = strtolower($target);
        foreach ($headers as $key => $value) {
            if (is_string($key) && strtolower($key) === $needle) {
                if (is_array($value) && isset($value[0]) && is_scalar($value[0])) {
                    return trim((string) $value[0]);
                }
                if (is_scalar($value)) {
                    return trim((string) $value);
                }
            }
        }

        return '';
    }

    private static function readPhpInputBounded(int $maxBytes): ?string
    {
        $stream = @fopen('php://input', 'rb');
        if ($stream === false) {
            return '';
        }

        try {
            $data = stream_get_contents($stream, $maxBytes + 1);
            if (!is_string($data)) {
                return '';
            }
            if (strlen($data) > $maxBytes) {
                return null;
            }

            return $data;
        } finally {
            fclose($stream);
        }
    }
}

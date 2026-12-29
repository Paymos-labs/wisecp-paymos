<?php

/**
 * Paymos Payments for WISECP v5 — Native PaymentGatewayModule Adapter.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

use Paymos\Wisecp\Client;
use Paymos\Wisecp\Constants;
use Paymos\Wisecp\FileStateStore;
use Paymos\Wisecp\PaymosException;
use Paymos\Wisecp\Redactor;
use Paymos\Wisecp\StateStoreInterface;
use Paymos\Wisecp\WebhookProcessor;
use Paymos\Wisecp\WebhookVerifier;

// Zero-dependency PSR-4 autoloader for Paymos\Wisecp\ when installed directly in WISECP.
spl_autoload_register(static function (string $class): void {
    $prefix = 'Paymos\\Wisecp\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $path = __DIR__ . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
    if (is_file($path)) {
        require_once $path;
    }
});

/**
 * Native WISECP v5 Paymos Payment Gateway Module.
 *
 * Implements:
 * - config_fields(): admin form definition with write-only secret fields
 * - payment_area(): signed POST /v1/invoices + strict payment_url validation + order snapshot persistence
 * - callback_process(): fail-closed HMAC webhook verification, reverse-verification GET /v1/invoices/{id},
 *   cross-environment isolation, atomic flock() deduplication, monotonic WISECP settlement, explicit http_response_code()
 * - refund(): server-calculated POST /v1/refunds (mode: full | overpayment)
 */
class Paymos extends PaymentGatewayModule
{
    public $name = 'Paymos';
    public $config = [];
    public $lang = [];
    public $checkout = [];
    public $clientInfo = [];
    public $links = [];

    private ?Client $clientOverride = null;
    private ?StateStoreInterface $stateStore = null;

    /** @var callable(): int */
    private $clock;

    /** @var callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null */
    private $transportOverride = null;

    /**
     * @param callable(): int|null $clock
     */
    public function __construct(
        ?Client $client = null,
        ?StateStoreInterface $stateStore = null,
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
            $this->lang = $this->loadLanguage('en');
        }

        $this->clientOverride = $client;
        $this->stateStore = $stateStore;
        $this->clock = $clock ?? static fn(): int => time();
    }

    /**
     * @param array<string, mixed> $config
     */
    public function setConfig(array $config): void
    {
        $this->config = $config;
        $this->clientOverride = null;
    }

    /**
     * @param callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null $transport
     */
    public function setTransport(?callable $transport): void
    {
        $this->transportOverride = $transport;
        $this->clientOverride = null;
    }

    public function setStateStore(StateStoreInterface $stateStore): void
    {
        $this->stateStore = $stateStore;
    }

    public function defaultStateFilePath(): string
    {
        $settings = $this->settings();
        $scopeKey = substr(
            hash('sha256', __DIR__ . '|' . (string) ($settings['project_id'] ?? '') . '|' . php_uname('n')),
            0,
            24
        );

        $localDir = __DIR__ . DIRECTORY_SEPARATOR . 'storage';
        if ((is_dir($localDir) && !is_link($localDir) && is_writable($localDir)) || (!file_exists($localDir) && !is_link($localDir) && is_writable(__DIR__))) {
            return $localDir . DIRECTORY_SEPARATOR . 'state-' . $scopeKey . '.json';
        }

        return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos-wisecp-' . $scopeKey . DIRECTORY_SEPARATOR . 'state.json';
    }

    public function getStateStore(): StateStoreInterface
    {
        if ($this->stateStore === null) {
            $this->stateStore = new FileStateStore($this->defaultStateFilePath());
        }

        return $this->stateStore;
    }

    /**
     * @return array<string, mixed>
     */
    public function loadLanguage(string $locale = 'en'): array
    {
        $safeLocale = strtolower(trim($locale)) === 'tr' ? 'tr' : 'en';
        $file = __DIR__ . DIRECTORY_SEPARATOR . 'lang' . DIRECTORY_SEPARATOR . $safeLocale . '.php';
        if (is_file($file)) {
            $loaded = require $file;
            if (is_array($loaded)) {
                return $loaded;
            }
        }

        return [];
    }

    /**
     * @return 'live'|'sandbox'
     */
    public function getActiveEnvironment(): string
    {
        $settings = $this->settings();
        $env = strtolower(trim((string) ($settings['environment'] ?? 'sandbox')));

        return $env === 'live' ? 'live' : 'sandbox';
    }

    public function isSandbox(): bool
    {
        return $this->getActiveEnvironment() === 'sandbox';
    }

    public function get_webhook_url(): string
    {
        if (isset($this->links['callback']) && is_string($this->links['callback']) && trim($this->links['callback']) !== '') {
            return trim($this->links['callback']);
        }

        return '/payment/Paymos/callback';
    }

    /**
     * Return WISECP admin configuration field definitions with strict write-only secrets.
     *
     * Raw secrets are NEVER returned in 'value'.
     *
     * @return array<string, array<string, mixed>>
     */
    public function config_fields(): array
    {
        $settings = $this->settings();
        $lang = $this->lang;
        $isConfigured = static fn(string $key): bool => isset($settings[$key]) && is_string($settings[$key]) && trim($settings[$key]) !== '';

        $secretPlaceholder = static fn(string $key): string => $isConfigured($key)
            ? (string) ($lang['secret-configured-placeholder'] ?? 'Stored securely (leave blank to keep unchanged)')
            : (string) ($lang['secret-empty-placeholder'] ?? 'Not configured');

        return [
            'environment' => [
                'type'        => 'select',
                'label'       => (string) ($lang['environment'] ?? 'Environment'),
                'description' => (string) ($lang['environment-desc'] ?? ''),
                'options'     => [
                    'sandbox' => (string) ($lang['environment-sandbox'] ?? 'Sandbox (Test)'),
                    'live'    => (string) ($lang['environment-live'] ?? 'Live (Production)'),
                ],
                'value'       => $this->getActiveEnvironment(),
            ],
            'project_id' => [
                'type'        => 'text',
                'label'       => (string) ($lang['project-id'] ?? 'Project ID'),
                'description' => (string) ($lang['project-id-desc'] ?? ''),
                'value'       => (string) ($settings['project_id'] ?? ''),
            ],
            'live_api_key' => [
                'type'        => 'text',
                'write_only'  => true,
                'label'       => (string) ($lang['live-api-key'] ?? 'Live Payment API Key'),
                'description' => (string) ($lang['live-api-key-desc'] ?? ''),
                'value'       => '',
                'placeholder' => $isConfigured('live_api_key')
                    ? Redactor::maskKey((string) $settings['live_api_key']) . ' (' . $secretPlaceholder('live_api_key') . ')'
                    : $secretPlaceholder('live_api_key'),
                'configured'  => $isConfigured('live_api_key'),
            ],
            'live_api_secret' => [
                'type'        => 'password',
                'write_only'  => true,
                'label'       => (string) ($lang['live-api-secret'] ?? 'Live API Secret'),
                'description' => (string) ($lang['live-api-secret-desc'] ?? ''),
                'value'       => '',
                'placeholder' => $secretPlaceholder('live_api_secret'),
                'configured'  => $isConfigured('live_api_secret'),
            ],
            'live_webhook_secret' => [
                'type'        => 'password',
                'write_only'  => true,
                'label'       => (string) ($lang['live-webhook-secret'] ?? 'Live Webhook Secret'),
                'description' => (string) ($lang['live-webhook-secret-desc'] ?? ''),
                'value'       => '',
                'placeholder' => $secretPlaceholder('live_webhook_secret'),
                'configured'  => $isConfigured('live_webhook_secret'),
            ],
            'live_prev_webhook_secret' => [
                'type'        => 'password',
                'write_only'  => true,
                'label'       => (string) ($lang['live-prev-webhook-secret'] ?? 'Previous Live Webhook Secret'),
                'description' => (string) ($lang['live-prev-webhook-secret-desc'] ?? ''),
                'value'       => '',
                'placeholder' => $secretPlaceholder('live_prev_webhook_secret'),
                'configured'  => $isConfigured('live_prev_webhook_secret'),
            ],
            'test_api_key' => [
                'type'        => 'text',
                'write_only'  => true,
                'label'       => (string) ($lang['test-api-key'] ?? 'Sandbox Payment API Key'),
                'description' => (string) ($lang['test-api-key-desc'] ?? ''),
                'value'       => '',
                'placeholder' => $isConfigured('test_api_key')
                    ? Redactor::maskKey((string) $settings['test_api_key']) . ' (' . $secretPlaceholder('test_api_key') . ')'
                    : $secretPlaceholder('test_api_key'),
                'configured'  => $isConfigured('test_api_key'),
            ],
            'test_api_secret' => [
                'type'        => 'password',
                'write_only'  => true,
                'label'       => (string) ($lang['test-api-secret'] ?? 'Sandbox API Secret'),
                'description' => (string) ($lang['test-api-secret-desc'] ?? ''),
                'value'       => '',
                'placeholder' => $secretPlaceholder('test_api_secret'),
                'configured'  => $isConfigured('test_api_secret'),
            ],
            'test_webhook_secret' => [
                'type'        => 'password',
                'write_only'  => true,
                'label'       => (string) ($lang['test-webhook-secret'] ?? 'Sandbox Webhook Secret'),
                'description' => (string) ($lang['test-webhook-secret-desc'] ?? ''),
                'value'       => '',
                'placeholder' => $secretPlaceholder('test_webhook_secret'),
                'configured'  => $isConfigured('test_webhook_secret'),
            ],
            'test_prev_webhook_secret' => [
                'type'        => 'password',
                'write_only'  => true,
                'label'       => (string) ($lang['test-prev-webhook-secret'] ?? 'Previous Sandbox Webhook Secret'),
                'description' => (string) ($lang['test-prev-webhook-secret-desc'] ?? ''),
                'value'       => '',
                'placeholder' => $secretPlaceholder('test_prev_webhook_secret'),
                'configured'  => $isConfigured('test_prev_webhook_secret'),
            ],
            'customer_fee_percent' => [
                'type'        => 'number',
                'label'       => (string) ($lang['customer-fee-percent'] ?? 'Customer Fee Share (%)'),
                'description' => (string) ($lang['customer-fee-percent-desc'] ?? ''),
                'min'         => 0,
                'max'         => 100,
                'value'       => (int) ($settings['customer_fee_percent'] ?? 0),
            ],
            'webhook_tolerance' => [
                'type'        => 'number',
                'label'       => (string) ($lang['webhook-tolerance'] ?? 'Webhook Replay Tolerance (seconds)'),
                'description' => (string) ($lang['webhook-tolerance-desc'] ?? ''),
                'min'         => Constants::MIN_WEBHOOK_TOLERANCE_SECONDS,
                'max'         => Constants::MAX_WEBHOOK_TOLERANCE_SECONDS,
                'value'       => (int) ($settings['webhook_tolerance'] ?? Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS),
            ],
            'webhook_url' => [
                'type'        => 'readonly',
                'label'       => (string) ($lang['webhook-url'] ?? 'Webhook Callback URL'),
                'description' => (string) ($lang['webhook-url-desc'] ?? ''),
                'value'       => $this->get_webhook_url(),
            ],
        ];
    }

    /**
     * Build a configured Paymos API Client for the active WISECP environment.
     *
     * @throws InvalidArgumentException
     */
    public function getClient(): Client
    {
        if ($this->clientOverride !== null) {
            return $this->clientOverride;
        }

        $settings = $this->settings();
        $isSandbox = $this->isSandbox();
        $apiKey = trim((string) ($isSandbox ? ($settings['test_api_key'] ?? '') : ($settings['live_api_key'] ?? '')));
        $apiSecret = trim((string) ($isSandbox ? ($settings['test_api_secret'] ?? '') : ($settings['live_api_secret'] ?? '')));
        $projectId = trim((string) ($settings['project_id'] ?? ''));

        if ($apiKey !== '' || $apiSecret !== '') {
            $meta = Redactor::validateCredentialPair($apiKey, $apiSecret);
            $expectedEnv = $isSandbox ? 'sandbox' : 'live';
            if ($meta['environment'] !== $expectedEnv) {
                throw new InvalidArgumentException("Configured credentials do not match active {$expectedEnv} environment.");
            }
            if ($meta['role'] !== 'payment') {
                throw new InvalidArgumentException('WISECP Paymos gateway requires a Payment API key (pk_*).');
            }
        }

        return new Client(
            $apiKey,
            $apiSecret,
            $projectId,
            Constants::API_BASE_URL,
            Constants::DEFAULT_TIMEOUT_SECONDS,
            $this->transportOverride,
            $this->clock
        );
    }

    /**
     * Create a Paymos Hosted Checkout invoice and render the verified redirect HTML for WISECP.
     *
     * @param array<string, mixed> $params
     */
    public function payment_area(array $params = []): string
    {
        $source = array_merge(is_array($this->checkout) ? $this->checkout : [], $params);
        $settings = $this->settings();

        try {
            $client = $this->getClient();
            $orderId = $this->extractOrderId($source);
            $externalOrderId = isset($source['external_order_id']) && is_string($source['external_order_id']) && trim($source['external_order_id']) !== ''
                ? trim($source['external_order_id'])
                : 'wisecp-' . $orderId;

            $currency = $this->resolveCurrencyCode($source['currency'] ?? ($source['cid'] ?? ''));
            $formattedAmount = Client::formatAmountForCurrency($source['amount'] ?? null, $currency);

            $projectId = trim((string) ($settings['project_id'] ?? $client->getProjectId()));
            $payload = [
                'project_id'        => $projectId,
                'amount'            => $formattedAmount,
                'currency'          => $currency,
                'external_order_id' => $externalOrderId,
            ];

            $feePercent = (int) ($settings['customer_fee_percent'] ?? 0);
            if ($feePercent > 0 && $feePercent <= 100) {
                $payload['customer_fee_percent'] = $feePercent;
            }

            $clientId = $this->extractClientId($source);
            if ($clientId !== null) {
                $payload['client_id'] = $clientId;
            }

            if (isset($source['network']) && is_string($source['network']) && trim($source['network']) !== '') {
                $payload['network'] = strtoupper(trim($source['network']));
            }

            if (isset($source['products']) && is_array($source['products']) && $source['products'] !== []) {
                $payload['products'] = $source['products'];
            }

            $invoice = $client->createInvoice($payload);
            $invoiceId = (string) ($invoice['invoice_id'] ?? '');
            $paymentUrl = Client::validatePaymentUrl((string) ($invoice['payment_url'] ?? ''), $invoiceId);

            // Persist authoritative checkout attempt snapshot for webhook reverse-verification & cross-env checks
            $isTest = isset($invoice['is_test']) && is_bool($invoice['is_test'])
                ? $invoice['is_test']
                : $this->isSandbox();

            if ($isTest !== $this->isSandbox()) {
                throw PaymosException::fromMessage(
                    502,
                    'environment_mismatch',
                    'Paymos API returned an invoice whose is_test environment does not match gateway configuration.'
                );
            }

            $this->getStateStore()->saveOrderAttempt($externalOrderId, [
                'order_id'          => $orderId,
                'external_order_id' => $externalOrderId,
                'invoice_id'        => $invoiceId,
                'is_test'           => $isTest,
                'project_id'        => (string) ($invoice['project_id'] ?? $projectId),
                'amount'            => $formattedAmount,
                'currency'          => $currency,
                'status'            => (string) ($invoice['status'] ?? 'awaiting_client'),
                'manual_review'     => false,
                'notes'             => [],
                'updated_at'        => ($this->clock)(),
            ]);

            return $this->renderRedirectHtml($paymentUrl);
        } catch (PaymosException | InvalidArgumentException $e) {
            $safeNotice = (string) ($this->lang['error-checkout-unavailable'] ?? 'Unable to initialize Paymos checkout right now.');

            return '<div class="paymos-payment-error" role="alert">'
                . htmlspecialchars($safeNotice, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
                . '</div>';
        }
    }

    /**
     * Process an incoming Paymos webhook callback for WISECP.
     *
     * Always sets the HTTP status code via http_response_code($result['status']).
     *
     * @param array{
     *   method?:string,
     *   headers?:array<int|string, mixed>,
     *   raw_body?:string,
     *   emit_http?:bool
     * }|null $requestOverride
     * @return array{
     *   status:int,
     *   headers:array<string, string>,
     *   body:string,
     *   action:string,
     *   event_id:?string,
     *   event_type:?string,
     *   manual_review:bool,
     *   reason:?string
     * }
     */
    public function callback_process(?array $requestOverride = null): array
    {
        $method = $requestOverride['method'] ?? (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $headers = $requestOverride['headers'] ?? WebhookVerifier::collectRequestHeaders();
        $rawBody = array_key_exists('raw_body', $requestOverride ?? [])
            ? (string) $requestOverride['raw_body']
            : WebhookVerifier::readPhpInputBounded(Constants::MAX_WEBHOOK_BODY_BYTES);
        $emitHttp = $requestOverride !== null
            ? (bool) ($requestOverride['emit_http'] ?? false)
            : true;

        $settings = $this->settings();
        $isSandbox = $this->isSandbox();
        $primarySecret = trim((string) ($isSandbox ? ($settings['test_webhook_secret'] ?? '') : ($settings['live_webhook_secret'] ?? '')));
        $previousSecret = trim((string) ($isSandbox ? ($settings['test_prev_webhook_secret'] ?? '') : ($settings['live_prev_webhook_secret'] ?? '')));
        $tolerance = (int) ($settings['webhook_tolerance'] ?? Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS);
        $projectId = trim((string) ($settings['project_id'] ?? ''));

        try {
            $client = $this->getClient();
        } catch (InvalidArgumentException) {
            // Even when API credentials are missing/misconfigured, still enforce HTTP/signature gates fail-closed
            $client = new Client('', '', '', Constants::API_BASE_URL, Constants::DEFAULT_TIMEOUT_SECONDS, $this->transportOverride, $this->clock);
        }

        $processor = new WebhookProcessor(
            $client,
            $this->getStateStore(),
            $primarySecret !== '' ? $primarySecret : null,
            $previousSecret !== '' ? $previousSecret : null,
            $tolerance,
            $isSandbox,
            $projectId,
            $this->clock
        );

        $result = $processor->process($method, $headers, $rawBody, [
            'onInvoiceSettled' => function (array $event, array $authoritative, array $order): void {
                $orderId = $order['order_id'] ?? $order['external_order_id'];
                if (class_exists('Transactions', false) && method_exists('Transactions', 'successful')) {
                    Transactions::successful($orderId, [
                        'invoice_id'        => (string) ($authoritative['invoice_id'] ?? $order['invoice_id']),
                        'external_order_id' => (string) $order['external_order_id'],
                        'status'            => (string) $authoritative['status'],
                        'amount'            => (string) $order['amount'],
                        'currency'          => (string) $order['currency'],
                        'is_test'           => (bool) $authoritative['is_test'],
                        'event_id'          => (string) $event['event_id'],
                    ]);
                }
            },
            'onInvoiceFailed' => function (array $event, array $authoritative, array $order): void {
                $orderId = $order['order_id'] ?? $order['external_order_id'];
                if (class_exists('Transactions', false) && method_exists('Transactions', 'failed')) {
                    Transactions::failed($orderId, [
                        'invoice_id' => (string) ($authoritative['invoice_id'] ?? $order['invoice_id']),
                        'status'     => (string) $authoritative['status'],
                        'event_id'   => (string) $event['event_id'],
                    ]);
                }
            },
            'onPaidLate' => function (array $event, ?array $order, string $note): void {
                $orderId = $order !== null ? ($order['order_id'] ?? $order['external_order_id']) : (string) ($event['data']['invoice_id'] ?? 'unknown');
                if (class_exists('Transactions', false) && method_exists('Transactions', 'addNote')) {
                    Transactions::addNote($orderId, $note);
                }
            },
            'onManualReview' => function (array $event, ?array $order, string $note): void {
                $orderId = $order !== null ? ($order['order_id'] ?? $order['external_order_id']) : (string) ($event['data']['invoice_id'] ?? $event['event_id']);
                if (class_exists('Transactions', false) && method_exists('Transactions', 'addNote')) {
                    Transactions::addNote($orderId, $note);
                }
            },
            'onRefundEvent' => function (array $event, ?array $order): void {
                $orderId = $order !== null ? ($order['order_id'] ?? $order['external_order_id']) : (string) ($event['data']['invoice_id'] ?? $event['event_id']);
                $note = sprintf(
                    'Paymos refund webhook %s (%s): status=%s',
                    (string) ($event['data']['withdrawal_id'] ?? 'unknown'),
                    (string) $event['event_type'],
                    (string) ($event['data']['status'] ?? 'unknown')
                );
                if (class_exists('Transactions', false) && method_exists('Transactions', 'addNote')) {
                    Transactions::addNote($orderId, Redactor::sanitizeForDisplay($note));
                }
            },
        ]);

        http_response_code($result['status']);

        if ($emitHttp) {
            if (!headers_sent()) {
                foreach ($result['headers'] as $name => $value) {
                    header($name . ': ' . $value, true);
                }
            }
            echo $result['body'];
        }

        return $result;
    }

    /**
     * Initiate a server-calculated Paymos refund via POST /v1/refunds (mode: full | overpayment).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function refund(array $params = []): array
    {
        $extraParams = [];
        foreach (Constants::REFUND_FORBIDDEN_FIELDS as $forbidden) {
            if (array_key_exists($forbidden, $params)) {
                $extraParams[$forbidden] = $params[$forbidden];
            }
        }

        $invoiceId = isset($params['invoice_id']) && is_string($params['invoice_id']) ? trim($params['invoice_id']) : '';
        $order = null;
        if ($invoiceId === '' && isset($params['external_order_id']) && is_string($params['external_order_id'])) {
            $order = $this->getStateStore()->findOrderAttempt(trim($params['external_order_id']));
            if ($order !== null && isset($order['invoice_id'])) {
                $invoiceId = (string) $order['invoice_id'];
            }
        } elseif ($invoiceId !== '') {
            $order = $this->getStateStore()->findOrderAttemptByInvoiceId($invoiceId);
        }

        $mode = isset($params['mode']) && is_string($params['mode']) ? strtolower(trim($params['mode'])) : 'full';
        $refundOrderId = isset($params['refund_external_order_id']) && is_string($params['refund_external_order_id']) && trim($params['refund_external_order_id']) !== ''
            ? trim($params['refund_external_order_id'])
            : (isset($params['external_order_id']) && is_string($params['external_order_id']) && trim($params['external_order_id']) !== ''
                ? trim($params['external_order_id'])
                : 'wisecp-refund-' . $invoiceId . '-' . $mode);

        try {
            $client = $this->getClient();
            $response = $client->createRefund($invoiceId, $mode, $refundOrderId, $extraParams);

            if ($order !== null && isset($order['external_order_id'])) {
                $note = sprintf(
                    'Paymos %s refund initiated (withdrawal_id=%s, status=%s).',
                    $mode,
                    (string) ($response['withdrawal_id'] ?? 'unknown'),
                    (string) ($response['status'] ?? 'created')
                );
                $updated = $order;
                $notes = isset($order['notes']) && is_array($order['notes']) ? $order['notes'] : [];
                if (!in_array($note, $notes, true)) {
                    $notes[] = $note;
                }
                $updated['notes'] = $notes;
                $updated['updated_at'] = ($this->clock)();
                $this->getStateStore()->saveOrderAttempt((string) $order['external_order_id'], $updated);
            }

            return [
                'status'        => 'successful',
                'withdrawal_id' => $response['withdrawal_id'] ?? null,
                'invoice_id'    => $response['invoice_id'] ?? $invoiceId,
                'mode'          => $response['mode'] ?? $mode,
                'amount'        => $response['amount'] ?? null,
                'currency'      => $response['currency'] ?? null,
                'network'       => $response['network'] ?? null,
                'refund_status' => $response['status'] ?? null,
                'data'          => $response,
            ];
        } catch (PaymosException | InvalidArgumentException $e) {
            return [
                'status'  => 'error',
                'message' => Redactor::sanitizeForDisplay($e->getMessage()),
            ];
        }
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

    /**
     * @param array<string, mixed> $source
     * @throws InvalidArgumentException
     */
    private function extractOrderId(array $source): string
    {
        foreach (['checkout_id', 'order_id', 'id'] as $candidate) {
            if (isset($source[$candidate]) && (is_string($source[$candidate]) || is_int($source[$candidate]))) {
                $clean = trim((string) $source[$candidate]);
                if ($clean !== '') {
                    return $clean;
                }
            }
        }

        throw new InvalidArgumentException('WISECP checkout_id is required to create a Paymos invoice.');
    }

    /**
     * @param array<string, mixed> $source
     */
    private function extractClientId(array $source): ?string
    {
        foreach (['client_id', 'user_id'] as $key) {
            if (isset($source[$key]) && (is_string($source[$key]) || is_int($source[$key]))) {
                $val = trim((string) $source[$key]);
                if ($val !== '') {
                    return 'wisecp-client-' . $val;
                }
            }
        }
        if (isset($this->clientInfo['id']) && (is_string($this->clientInfo['id']) || is_int($this->clientInfo['id']))) {
            $val = trim((string) $this->clientInfo['id']);
            if ($val !== '') {
                return 'wisecp-client-' . $val;
            }
        }

        return null;
    }

    /**
     * Resolve WISECP currency code from ISO code string or WISECP numeric currency ID.
     *
     * @throws InvalidArgumentException
     */
    private function resolveCurrencyCode(mixed $currency): string
    {
        if (is_int($currency) || (is_string($currency) && ctype_digit(trim($currency)))) {
            $cid = (int) $currency;
            if (class_exists('Money', false) && method_exists('Money', 'Currency')) {
                $resolved = Money::Currency($cid);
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

        throw new InvalidArgumentException('Invoice currency code is required.');
    }

    private function renderRedirectHtml(string $paymentUrl): string
    {
        $escapedUrl = htmlspecialchars($paymentUrl, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $buttonText = htmlspecialchars(
            (string) ($this->lang['pay-button'] ?? 'Continue to Paymos Hosted Checkout'),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
        $noticeText = htmlspecialchars(
            (string) ($this->lang['redirect-notice'] ?? 'You will be redirected to Paymos Hosted Checkout to complete your payment.'),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );

        return '<div class="paymos-payment-area">'
            . '<p>' . $noticeText . '</p>'
            . '<a class="paymos-checkout-button" href="' . $escapedUrl . '" rel="noopener noreferrer">' . $buttonText . '</a>'
            . '</div>';
    }
}

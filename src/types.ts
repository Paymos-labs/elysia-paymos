export const PAYMOS_API_BASE_URL = "https://api.paymos.io";
export const PAYMOS_USER_AGENT = "paymos-elysia/1.0.0";
export const DEFAULT_TIMEOUT_MS = 20_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

/** Accepted stablecoins (4). XAUT is a gold-backed asset and listed separately. */
export const PAYMOS_STABLECOINS = ["USDT", "USDC", "USD1", "DAI"] as const;

/** Accepted gold-backed asset (1). */
export const PAYMOS_GOLD_BACKED_ASSETS = ["XAUT"] as const;

/** All 5 accepted crypto assets (4 stablecoins + 1 gold-backed asset XAUT). */
export const PAYMOS_ACCEPTED_ASSETS = [
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const;

/** All 13 mainnet networks supported for deposits. */
export const PAYMOS_DEPOSIT_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "PLASMA",
  "SUI",
] as const;

/** All 11 mainnet networks supported for withdrawals (NEAR and SUI are deposit-only). */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const;

export const PAYMOS_INVOICE_STATUSES = [
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

export const PAYMOS_WITHDRAWAL_STATUSES = [
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const;

export const PAYMOS_PAYMENT_CHANNEL_STATUSES = ["active", "blocked", "provisioning"] as const;
export const PAYMOS_DEPOSIT_STATUSES = ["confirming", "reorged", "confirmed"] as const;
export const PAYMOS_REFUND_MODES = ["full", "overpayment"] as const;
export const PAYMOS_SIMULATE_INVOICE_STAGES = [
  "paid",
  "overpaid",
  "underpay",
  "cancel",
  "paid_late",
] as const;
export const PAYMOS_SIMULATE_REFUND_STATUSES = ["completed", "failed", "cancelled"] as const;
export const PAYMOS_SIMULATE_DEPOSIT_STAGES = ["confirming", "reorged", "confirmed"] as const;

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosAcceptedAsset = (typeof PAYMOS_ACCEPTED_ASSETS)[number];
export type DepositNetworkCode = (typeof PAYMOS_DEPOSIT_NETWORKS)[number] | (string & {});
export type WithdrawalNetworkCode = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number] | (string & {});
export type InvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number] | (string & {});
export type WithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number] | (string & {});
export type PaymentChannelStatus =
  | (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number]
  | (string & {});
export type PaymentChannelNetworkStatus = "provisioning" | "active" | (string & {});
export type PaymentChannelDepositStatus =
  | (typeof PAYMOS_DEPOSIT_STATUSES)[number]
  | (string & {});
export type RefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type SimulateInvoiceStage = (typeof PAYMOS_SIMULATE_INVOICE_STAGES)[number];
export type SimulateRefundStatus = (typeof PAYMOS_SIMULATE_REFUND_STATUSES)[number];
export type SimulateDepositStage = (typeof PAYMOS_SIMULATE_DEPOSIT_STAGES)[number];

export type PaymosWebhookEventType =
  | "invoice.awaiting_payment"
  | "invoice.confirming"
  | "invoice.underpaid_waiting"
  | "invoice.paid"
  | "invoice.paid_over"
  | "invoice.underpaid"
  | "invoice.expired"
  | "invoice.cancelled"
  | "invoice.paid_late"
  | "withdrawal.created"
  | "withdrawal.processing"
  | "withdrawal.completed"
  | "withdrawal.failed"
  | "withdrawal.cancelled"
  | "withdrawal.completion_rewound"
  | "payment_channel.deposit.confirming"
  | "payment_channel.deposit.reorged"
  | "payment_channel.deposit.confirmed"
  | (string & {});

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  event_id: string;
  event_type: PaymosWebhookEventType;
  version: number;
  occurred_at: number;
  data: TData;
  [key: string]: unknown;
}

export interface InvoiceProduct {
  title: string;
  description?: string | null;
  quantity: number;
  unit_amount: string;
}

export interface InvoiceOrder {
  external_id: string;
  client_id?: string;
  amount: string;
  currency: string;
  network?: DepositNetworkCode;
  products?: InvoiceProduct[];
}

export interface InvoiceTransfer {
  tx_hash: string;
  amount: string;
  status: "confirming" | "confirmed" | (string & {});
  created_at: number;
  confirmed_at?: number;
  required_confirmations?: number;
  estimated_confirmation_at?: number;
  explorer_url?: string;
}

export interface InvoicePayment {
  currency: string;
  network: DepositNetworkCode;
  chain_id?: number;
  contract_address?: string;
  expected: string;
  address?: string;
  exchange_rate?: string;
  paid?: string;
  remaining?: string;
  fee?: string;
  net?: string;
  transfers?: InvoiceTransfer[];
}

export interface Invoice {
  invoice_id: string;
  project_id: string;
  status: InvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  payment_url: string;
  order: InvoiceOrder;
  payment?: InvoicePayment;
  created_at: number;
  updated_at: number;
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number | null;
}

export interface InvoiceListItem {
  invoice_id: string;
  project_id: string;
  external_order_id: string;
  client_id?: string;
  status: InvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  currency: string;
  network?: DepositNetworkCode;
  created_at: number;
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number | null;
}

export interface InvoiceListPage {
  items: InvoiceListItem[];
  next_cursor: string | null;
}

export interface CreateInvoiceInput {
  project_id: string;
  amount: string;
  currency: string;
  external_order_id: string;
  /**
   * Optional deposit network for crypto-priced invoices (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
   * Automatically omitted on the wire for fiat-priced invoices (e.g. `USD`, `EUR`).
   */
  network?: DepositNetworkCode | null;
  customer_fee_percent?: number | null;
  client_id?: string | null;
  products?: readonly InvoiceProduct[] | null;
}

export interface ConfirmInvoicePaymentInput {
  currency: string;
  network: DepositNetworkCode;
}

export interface ListInvoicesParams {
  project_id?: string;
  limit?: number;
  cursor?: string;
  status?: readonly InvoiceStatus[];
  external_order_id?: string;
  created_from?: number;
  created_to?: number;
}

export interface PaymentChannelToken {
  symbol: string;
  minimum_deposit?: string | null;
}

export interface PaymentChannelNetwork {
  network: DepositNetworkCode;
  status: PaymentChannelNetworkStatus;
  address?: string;
  tokens: PaymentChannelToken[];
}

export interface PaymentChannel {
  id: string;
  project_id: string;
  external_id: string;
  status: PaymentChannelStatus;
  is_accepting_payments: boolean;
  is_fully_provisioned: boolean;
  is_test: boolean;
  applied_fee_percent: number;
  customer_fee_percent: number;
  networks: PaymentChannelNetwork[];
  created_at: number;
  updated_at: number;
}

export interface PaymentChannelListPage {
  items: PaymentChannel[];
  next_cursor: string | null;
}

export interface CreatePaymentChannelInput {
  project_id: string;
  external_id: string;
}

export interface SimulatePaymentChannelDepositInput {
  amount: string;
  currency: string;
  network: DepositNetworkCode;
  stage?: SimulateDepositStage;
}

export interface ListPaymentChannelsParams {
  project_id?: string;
  external_id?: string;
  status?: readonly PaymentChannelStatus[];
  limit?: number;
  cursor?: string;
}

export interface PaymentChannelDeposit {
  id: string;
  payment_channel_id: string;
  project_id: string;
  payment_channel_external_id: string;
  status: PaymentChannelDepositStatus;
  is_final: boolean;
  is_test: boolean;
  currency: string;
  network: DepositNetworkCode;
  chain_id?: number;
  contract_address?: string;
  gross: string;
  fee: string;
  net: string;
  applied_fee_percent?: number;
  customer_fee_percent?: number;
  tx_hash: string;
  transfer_id?: string;
  source_address?: string;
  destination_address: string;
  block_height?: number;
  first_included_block_timestamp?: number;
  explorer_url?: string;
  created_at: number;
  updated_at: number;
  confirmed_at?: number;
}

export interface PaymentChannelDepositFeedBlockage {
  deposit_id: string;
  reason: string;
}

export interface PaymentChannelDepositFeedPage {
  items: PaymentChannelDeposit[];
  next_cursor: string;
  blocked?: PaymentChannelDepositFeedBlockage;
}

export interface ListPaymentChannelDepositsParams {
  project_id?: string;
  payment_channel_id?: string;
  confirmed_from?: number;
  limit?: number;
  cursor?: string;
}

export interface CreateRefundInput {
  invoice_id: string;
  mode: RefundMode;
  external_order_id: string;
}

export interface Refund {
  withdrawal_id: string;
  invoice_id: string;
  project_id: string;
  type: "refund";
  mode: RefundMode;
  external_order_id: string;
  status: WithdrawalStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string;
  currency: string;
  network: DepositNetworkCode;
  destination_address: string;
  first_sender: string;
  tx_hash?: string;
  explorer_url?: string;
  created_at: number;
  completed_at?: number;
  failed_at?: number;
  cancelled_at?: number;
}

export interface RefundListPage {
  items: Refund[];
  next_cursor: string | null;
}

export interface ListRefundsParams {
  invoice_id?: string;
  status?: readonly WithdrawalStatus[];
  created_from?: string;
  created_to?: string;
  cursor?: string;
  limit?: number;
}

export interface Balance {
  currency: string;
  available: string;
}

export interface CreateWithdrawalInput {
  destination_address: string;
  network: WithdrawalNetworkCode;
  currency: string;
  amount: string;
  external_order_id: string;
}

export interface Withdrawal {
  withdrawal_id: string;
  external_order_id: string;
  status: WithdrawalStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string;
  currency: string;
  network: WithdrawalNetworkCode;
  destination_address: string;
  tx_hash?: string;
  explorer_url?: string;
  created_at: number;
  completed_at?: number;
  failed_at?: number;
  cancelled_at?: number;
}

export type WithdrawalListItem = Omit<Withdrawal, "tx_hash" | "explorer_url">;

export interface WithdrawalListPage {
  items: WithdrawalListItem[];
  next_cursor: string | null;
}

export interface ListWithdrawalsParams {
  status?: readonly WithdrawalStatus[];
  external_order_id?: string;
  created_from?: number;
  created_to?: number;
  cursor?: string;
  limit?: number;
}

export interface ServerTimeResponse {
  server_time: number;
}

export interface RetryOptions {
  maxRetries?: number;
  baseDelayMs?: number;
  /** Upper bound in milliseconds for any single retry delay or `Retry-After` wait. Defaults to `30000`. */
  maxRetryDelayMs?: number;
}

export interface BaseUrlValidationOptions {
  /**
   * Permit plaintext `http://` ONLY for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`)
   * in local test setups. Never permits non-loopback `http://`. Defaults to `false`.
   */
  allowInsecureHttp?: boolean;
}

export interface PaymosClientOptions {
  /** Paymos Payment API key (`pk_test_*` / `pk_live_*`), or a Payout key (`rk_*`) for payout-only clients. */
  apiKey?: string;
  /** Paymos API secret matching `apiKey`. */
  apiSecret?: string;
  /** Optional dedicated Paymos Payout API key (`rk_test_*` / `rk_live_*`) for balances and withdrawals. */
  payoutApiKey?: string;
  /** Optional dedicated Paymos Payout API secret matching `payoutApiKey`. */
  payoutApiSecret?: string;
  /**
   * Paymos API base URL. Defaults to `"https://api.paymos.io"` (same host for both Sandbox and Production).
   */
  baseUrl?: string;
  /**
   * Allow loopback `http://` base URLs (`http://localhost`, `http://127.0.0.1`, `http://[::1]`)
   * for local tests only. Defaults to `false`.
   */
  allowInsecureHttp?: boolean;
  /** Per-attempt HTTP timeout in milliseconds. Defaults to `20000`. */
  timeoutMs?: number;
  /** Maximum response body size in bytes to read before aborting. Defaults to `2097152` (2 MiB). */
  maxResponseBytes?: number;
  /** Retry configuration, or `false` to disable retries. */
  retry?: RetryOptions | false;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  clock?: () => number;
  /** Custom sleep implementation for retry backoff (useful in tests). */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

export interface RequestCallOptions {
  signal?: AbortSignal;
}

export interface RawRequestOptions {
  body?: unknown;
  query?: string;
  signal?: AbortSignal;
  credentialKind?: "payment" | "payout";
  /** Set `false` for unauthenticated system endpoints such as `GET /v1/time`. Defaults to `true`. */
  authenticated?: boolean;
}

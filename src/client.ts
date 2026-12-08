import {
  PAYMOS_TIMESTAMP_HEADER,
  buildCanonicalQuery,
  encodePathSegment,
  normalizeRawQueryString,
  signRequest,
} from "./crypto.js";
import {
  DEFAULT_MAX_RETRY_DELAY_MS,
  MAX_TIMER_DELAY_MS,
  PaymosConfigurationError,
  PaymosError,
  buildApiError,
  parseRetryAfterMs,
  redactSecrets,
} from "./errors.js";
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_API_BASE_URL,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
  PAYMOS_USER_AGENT,
  type Balance,
  type BaseUrlValidationOptions,
  type ConfirmInvoicePaymentInput,
  type CreateInvoiceInput,
  type CreatePaymentChannelInput,
  type CreateRefundInput,
  type CreateWithdrawalInput,
  type Invoice,
  type InvoiceListPage,
  type InvoiceProduct,
  type ListInvoicesParams,
  type ListPaymentChannelDepositsParams,
  type ListPaymentChannelsParams,
  type ListRefundsParams,
  type ListWithdrawalsParams,
  type PaymentChannel,
  type PaymentChannelDeposit,
  type PaymentChannelDepositFeedPage,
  type PaymentChannelListPage,
  type PaymosClientOptions,
  type RawRequestOptions,
  type Refund,
  type RefundListPage,
  type RequestCallOptions,
  type ServerTimeResponse,
  type SimulateInvoiceStage,
  type SimulatePaymentChannelDepositInput,
  type SimulateRefundStatus,
  type Withdrawal,
  type WithdrawalListPage,
} from "./types.js";

const ACCEPTED_ASSET_SET = new Set<string>(PAYMOS_ACCEPTED_ASSETS);
const SIMULATE_INVOICE_STAGE_SET = new Set<string>(PAYMOS_SIMULATE_INVOICE_STAGES);
const SIMULATE_REFUND_STATUS_SET = new Set<string>(PAYMOS_SIMULATE_REFUND_STATUSES);
const SIMULATE_DEPOSIT_STAGE_SET = new Set<string>(PAYMOS_SIMULATE_DEPOSIT_STAGES);
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;
const NON_NEGATIVE_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const PAYMENT_KEY_PREFIX_RE = /^pk_/i;
const PAYOUT_KEY_PREFIX_RE = /^rk_/i;
const TEST_ENV_KEY_RE = /^(?:pk|rk)_test_/i;
const LIVE_ENV_KEY_RE = /^(?:pk|rk)_live_/i;
const FORBIDDEN_REFUND_FIELDS = [
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
] as const;
const CUSTOM_INSPECT_SYMBOL = Symbol.for("nodejs.util.inspect.custom");
const responseTextDecoder = new TextDecoder("utf-8");

export function isAcceptedCryptoAsset(currency: string): boolean {
  return ACCEPTED_ASSET_SET.has(currency.trim().toUpperCase());
}

/**
 * Validates a non-negative decimal string with 1..20 integer digits and up to 18 fractional digits.
 * Accepts `"0"` and `"0.00"` (for example, zero-priced invoice line items).
 */
export function isValidNonNegativeDecimalAmount(value: string): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!NON_NEGATIVE_DECIMAL_RE.test(trimmed)) {
    return false;
  }
  return Number.isFinite(Number(trimmed));
}

/**
 * Validates a strictly positive decimal string with 1..20 integer digits and up to 18 fractional digits.
 */
export function isValidDecimalAmount(value: string): boolean {
  if (!isValidNonNegativeDecimalAmount(value)) {
    return false;
  }
  return /[1-9]/.test(value.trim());
}

function parseIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const value = Number(part);
    if (value < 0 || value > 255) return null;
    octets.push(value);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isReservedOrPrivateIpv4(octets: [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 (unspecified / this network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (RFC 6598 CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 (6to4 relay anycast)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
  return false;
}

function parseIpv6(rawHost: string): number[] | null {
  if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) return null;
  let addr = rawHost.slice(1, -1).toLowerCase();
  if (addr === "" || addr.includes("%")) return null;

  let embeddedIpv4Groups: number[] = [];
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const ipv4 = parseIpv4(addr.slice(lastColon + 1));
    if (!ipv4) return null;
    embeddedIpv4Groups = [(ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]];
    addr = addr.slice(0, lastColon);
    if (addr === ":") {
      addr = "::";
    } else if (addr.endsWith(":")) {
      addr += ":";
    }
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const parseSide = (segment: string): number[] | null => {
    if (segment === "") return [];
    const groups: number[] = [];
    for (const part of segment.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      groups.push(Number.parseInt(part, 16));
    }
    return groups;
  };

  const left = parseSide(halves[0]!);
  if (!left) return null;

  if (halves.length === 1) {
    const combined = [...left, ...embeddedIpv4Groups];
    return combined.length === 8 ? combined : null;
  }

  const right = parseSide(halves[1]!);
  if (!right) return null;
  const totalSpecified = left.length + right.length + embeddedIpv4Groups.length;
  if (totalSpecified >= 8) return null;
  const zeros = new Array<number>(8 - totalSpecified).fill(0);
  return [...left, ...zeros, ...right, ...embeddedIpv4Groups];
}

function isGlobalUnicastIpv6(groups: number[]): boolean {
  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const g2 = groups[2]!;
  // Only IANA Global Unicast 2000::/3 is permitted.
  if ((g0 & 0xe000) !== 0x2000) return false;
  if (g0 === 0x2001 && (g1 & 0xfe00) === 0x0000) return false; // 2001::/23 IETF protocol assignments (Teredo/ORCHID/benchmarking)
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return false; // 2001:2::/48 benchmarking
  if (g0 === 0x2001 && g1 === 0x0db8) return false; // 2001:db8::/32 documentation
  if (g0 === 0x2002) return false; // 2002::/16 6to4
  if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return false; // 3fff::/20 documentation (RFC 9637)
  return true;
}

function isLoopbackHost(rawHost: string, parsedHost: string): boolean {
  if (rawHost === "localhost" && parsedHost === "localhost") {
    return true;
  }
  if (rawHost === "127.0.0.1" && parsedHost === "127.0.0.1") {
    return true;
  }
  if (rawHost === "[::1]" && (parsedHost === "[::1]" || parsedHost === "::1")) {
    return true;
  }
  return false;
}

/**
 * Strict ASCII-only anti-SSRF validator for Paymos API base URLs.
 * Allows public `https://` root URLs by default (`https://api.paymos.io`).
 * Loopback `http://` (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) is permitted
 * ONLY when `options.allowInsecureHttp === true`.
 */
export function isValidBaseUrl(rawUrl: string, options?: BaseUrlValidationOptions): boolean {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  // Reject whitespace, control characters, and any non-ASCII characters (including Unicode full-width dots).
  if (NON_PRINTABLE_ASCII_RE.test(rawUrl)) return false;

  const allowInsecureHttp = options?.allowInsecureHttp === true;
  const rawMatch = /^(https?):\/\/(\[[^\]]+\]|[^/?#:@\\[\]]+)(?::(\d{1,5}))?\/?$/i.exec(rawUrl);
  if (!rawMatch) return false;

  const rawScheme = rawMatch[1]!.toLowerCase();
  const rawHost = rawMatch[2]!.toLowerCase();
  const rawPort = rawMatch[3];

  if (rawScheme === "http" && !allowInsecureHttp) return false;
  if (rawHost.includes("%")) return false;
  if (rawPort !== undefined) {
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) return false;
    const portNum = Number(rawPort);
    if (portNum < 1 || portNum > 65535) return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.pathname !== "/") return false;

  const host = parsed.hostname.toLowerCase();
  if (host === "" || NON_PRINTABLE_ASCII_RE.test(host)) return false;

  if (parsed.protocol === "http:") {
    return allowInsecureHttp && isLoopbackHost(rawHost, host);
  }
  if (parsed.protocol !== "https:") return false;

  if (host.startsWith("[") || host.includes(":")) {
    if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) return false;
    const normalizedHost = host.startsWith("[") ? host : `[${host}]`;
    const groups = parseIpv6(normalizedHost);
    return groups !== null && isGlobalUnicastIpv6(groups);
  }

  const ipv4 = parseIpv4(host);
  if (ipv4 !== null) {
    // Reject hex, octal, shorthand, integer, or trailing-dot IPv4 encodings that WHATWG URL normalized.
    if (rawHost !== host) return false;
    return !isReservedOrPrivateIpv4(ipv4);
  }

  if (rawHost.endsWith(".") || host.endsWith(".") || host.startsWith(".") || host.includes("..")) {
    return false;
  }

  if (
    host === "localhost" ||
    host === "ip6-localhost" ||
    host === "ip6-loopback" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localdomain") ||
    host.endsWith(".home.arpa") ||
    host.endsWith(".lan") ||
    host.endsWith(".arpa")
  ) {
    return false;
  }

  const labels = host.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return false;
    }
  }

  const tld = labels[labels.length - 1]!;
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) {
    return false;
  }

  return true;
}

export function normalizeBaseUrl(rawUrl: string, options?: BaseUrlValidationOptions): string {
  if (!isValidBaseUrl(rawUrl, options)) {
    throw new PaymosConfigurationError(
      options?.allowInsecureHttp
        ? "baseUrl must be a valid ASCII public HTTPS root URL or loopback HTTP URL (localhost / 127.0.0.1 / [::1])."
        : "baseUrl must be a valid ASCII public HTTPS root URL (defaults to https://api.paymos.io). Set allowInsecureHttp: true only for loopback http:// tests.",
    );
  }
  return new URL(rawUrl).origin;
}

function validateApiKey(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.length === 0 || INVALID_API_KEY_RE.test(value)) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a non-empty string without whitespace, control characters, or ':'.`,
    );
  }
  return value;
}

function validateApiSecret(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim() === "" || CONTROL_CHARS_RE.test(value)) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a non-empty string without control characters.`,
    );
  }
  return value;
}

function detectKeyEnvironment(apiKey: string): "test" | "live" | null {
  if (TEST_ENV_KEY_RE.test(apiKey)) return "test";
  if (LIVE_ENV_KEY_RE.test(apiKey)) return "live";
  return null;
}

function isIdempotentMethod(method: string): boolean {
  return method === "GET" || method === "HEAD" || method === "OPTIONS";
}

function isRetryable429Method(method: string): boolean {
  return isIdempotentMethod(method) || method === "POST";
}

function shouldRetryStatus(method: string, status: number): boolean {
  return (
    (status === 429 && isRetryable429Method(method)) ||
    (status >= 500 && status <= 599 && isIdempotentMethod(method))
  );
}

function backoffMs(baseDelayMs: number, attempt: number, maxRetryDelayMs: number): number {
  const computed = baseDelayMs * 2 ** Math.max(0, attempt - 1);
  if (!Number.isFinite(computed) || computed > maxRetryDelayMs) {
    return maxRetryDelayMs;
  }
  return Math.max(0, computed);
}

function createAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error && reason.name === "AbortError") {
    return reason;
  }
  const error = new Error("The operation was aborted.");
  error.name = "AbortError";
  return error;
}

function createTimeoutError(timeoutMs: number): Error {
  const error = new Error(`Request timed out after ${timeoutMs}ms.`);
  error.name = "TimeoutError";
  return error;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  if (signal?.aborted) {
    return Promise.reject(createAbortError(signal));
  }
  const boundedMs = Math.min(Math.floor(ms), MAX_TIMER_DELAY_MS);
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, boundedMs);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Creates a per-attempt AbortController backed by a `setTimeout` that is explicitly cleared
 * in `cleanup()` (`finally`) so completed requests leave zero dangling timers.
 */
function createAttemptSignal(
  timeoutMs: number,
  externalSignal?: AbortSignal,
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(createTimeoutError(timeoutMs));
  }, timeoutMs);

  const onExternalAbort = () => {
    clearTimeout(timer);
    controller.abort(externalSignal?.reason ?? createAbortError(externalSignal));
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      externalSignal?.removeEventListener("abort", onExternalAbort);
    },
  };
}

async function readBoundedResponseText(
  response: Response,
  maxResponseBytes: number,
): Promise<string> {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declaredLength = Number(contentLengthHeader.trim());
    if (declaredLength > maxResponseBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new PaymosError(
        `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PaymosError(
            `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    if (totalBytes === 0) return "";
    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return responseTextDecoder.decode(combined);
  }

  const buffer = new Uint8Array(await response.arrayBuffer());
  if (buffer.byteLength > maxResponseBytes) {
    throw new PaymosError(
      `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
    );
  }
  return buffer.byteLength === 0 ? "" : responseTextDecoder.decode(buffer);
}

function formatError(error: unknown, secrets: readonly string[]): string {
  const raw = error instanceof Error ? error.message : String(error);
  return redactSecrets(raw, secrets);
}

function requireNonEmptyField(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new TypeError(`${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function validateReason(reason: unknown): string {
  if (typeof reason !== "string" || reason.trim().length === 0 || reason.length > 500) {
    throw new TypeError(
      "Cancellation reason must be a non-empty string of 1 to 500 UTF-16 code units.",
    );
  }
  return reason.trim();
}

function normalizeInvoiceProduct(product: InvoiceProduct): InvoiceProduct {
  if (product === null || typeof product !== "object" || Array.isArray(product)) {
    throw new TypeError("Each invoice product item must be an object.");
  }
  if (typeof product.title !== "string" || product.title.trim() === "") {
    throw new TypeError("Invoice product title must be a non-empty string.");
  }
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1) {
    throw new TypeError("Invoice product quantity must be a positive integer.");
  }
  if (
    typeof product.unit_amount !== "string" ||
    !isValidNonNegativeDecimalAmount(product.unit_amount)
  ) {
    throw new TypeError("Invoice product unit_amount must be a non-negative decimal string.");
  }
  const normalized: InvoiceProduct = {
    title: product.title.trim(),
    quantity: product.quantity,
    unit_amount: product.unit_amount.trim(),
  };
  if (product.description !== undefined && product.description !== null) {
    if (typeof product.description !== "string") {
      throw new TypeError("Invoice product description must be a string or null.");
    }
    normalized.description = product.description;
  }
  return normalized;
}

interface CredentialPair {
  readonly apiKey: string;
  readonly apiSecret: string;
}

/**
 * Edge-compatible, zero-dependency Paymos Merchant API client built exclusively on Web Standards
 * (`crypto.subtle`, `TextEncoder`, `fetch`, `AbortController`).
 *
 * Supports Paymos Payment (`pk_*`) and optional Payout (`rk_*`) key separation.
 */
export class PaymosClient {
  readonly #paymentCreds: CredentialPair | null;
  readonly #payoutCreds: CredentialPair | null;
  readonly baseUrl: string;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;
  readonly #maxRetries: number;
  readonly #baseDelayMs: number;
  readonly #maxRetryDelayMs: number;
  readonly #fetchImpl: typeof globalThis.fetch;
  readonly #clock: () => number;
  readonly #sleep: (ms: number, signal?: AbortSignal) => Promise<void>;

  constructor(options: PaymosClientOptions) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosClient options are required.");
    }

    const hasPrimaryKey = options.apiKey !== undefined;
    const hasPrimarySecret = options.apiSecret !== undefined;
    if (hasPrimaryKey !== hasPrimarySecret) {
      throw new PaymosConfigurationError("apiKey and apiSecret must be provided together.");
    }

    const hasPayoutKey = options.payoutApiKey !== undefined;
    const hasPayoutSecret = options.payoutApiSecret !== undefined;
    if (hasPayoutKey !== hasPayoutSecret) {
      throw new PaymosConfigurationError(
        "payoutApiKey and payoutApiSecret must be provided together.",
      );
    }

    if (!hasPrimaryKey && !hasPayoutKey) {
      throw new PaymosConfigurationError(
        "Provide apiKey/apiSecret (Payment pk_*) and/or payoutApiKey/payoutApiSecret (Payout rk_*).",
      );
    }

    let paymentCreds: CredentialPair | null = null;
    let payoutCreds: CredentialPair | null = null;

    if (hasPrimaryKey) {
      const apiKey = validateApiKey(options.apiKey, "apiKey");
      const apiSecret = validateApiSecret(options.apiSecret, "apiSecret");
      if (PAYOUT_KEY_PREFIX_RE.test(apiKey)) {
        if (hasPayoutKey) {
          throw new PaymosConfigurationError(
            "apiKey must be a Payment key (pk_*) when payoutApiKey is also configured.",
          );
        }
        payoutCreds = { apiKey, apiSecret };
      } else {
        paymentCreds = { apiKey, apiSecret };
      }
    }

    if (hasPayoutKey) {
      const payoutApiKey = validateApiKey(options.payoutApiKey, "payoutApiKey");
      const payoutApiSecret = validateApiSecret(options.payoutApiSecret, "payoutApiSecret");
      if (PAYMENT_KEY_PREFIX_RE.test(payoutApiKey)) {
        throw new PaymosConfigurationError(
          "payoutApiKey must be a Payout key (rk_test_* or rk_live_*), not a Payment key (pk_*).",
        );
      }
      payoutCreds = { apiKey: payoutApiKey, apiSecret: payoutApiSecret };
    }

    if (paymentCreds && payoutCreds) {
      const paymentEnv = detectKeyEnvironment(paymentCreds.apiKey);
      const payoutEnv = detectKeyEnvironment(payoutCreds.apiKey);
      if (paymentEnv !== null && payoutEnv !== null && paymentEnv !== payoutEnv) {
        throw new PaymosConfigurationError(
          "Payment and Payout API keys must belong to the same environment (both test or both live).",
        );
      }
    }

    this.#paymentCreds = paymentCreds;
    this.#payoutCreds = payoutCreds;

    this.baseUrl = normalizeBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
      allowInsecureHttp: options.allowInsecureHttp,
    });

    this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (
      !Number.isSafeInteger(this.#timeoutMs) ||
      this.#timeoutMs <= 0 ||
      this.#timeoutMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `timeoutMs must be a positive integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }

    this.#maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (!Number.isSafeInteger(this.#maxResponseBytes) || this.#maxResponseBytes <= 0) {
      throw new PaymosConfigurationError("maxResponseBytes must be a positive integer.");
    }

    this.#maxRetries = options.retry === false ? 0 : (options.retry?.maxRetries ?? 2);
    this.#baseDelayMs = options.retry === false ? 0 : (options.retry?.baseDelayMs ?? 150);
    this.#maxRetryDelayMs =
      options.retry === false
        ? 0
        : (options.retry?.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS);
    if (!Number.isSafeInteger(this.#maxRetries) || this.#maxRetries < 0) {
      throw new PaymosConfigurationError("retry.maxRetries must be a non-negative integer.");
    }
    if (
      !Number.isSafeInteger(this.#baseDelayMs) ||
      this.#baseDelayMs < 0 ||
      this.#baseDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `retry.baseDelayMs must be a non-negative integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }
    if (
      !Number.isSafeInteger(this.#maxRetryDelayMs) ||
      this.#maxRetryDelayMs < 0 ||
      this.#maxRetryDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `retry.maxRetryDelayMs must be a non-negative integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }

    const fetchImpl =
      options.fetch ??
      (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
    if (typeof fetchImpl !== "function") {
      throw new PaymosConfigurationError("A Web Fetch implementation is required.");
    }
    this.#fetchImpl = fetchImpl;
    this.#clock = options.clock ?? Date.now;
    this.#sleep = options.sleep ?? defaultSleep;
  }

  get hasPaymentCredentials(): boolean {
    return this.#paymentCreds !== null;
  }

  get hasPayoutCredentials(): boolean {
    return this.#payoutCreds !== null;
  }

  #allSecrets(): string[] {
    const secrets: string[] = [];
    if (this.#paymentCreds) {
      secrets.push(this.#paymentCreds.apiSecret, this.#paymentCreds.apiKey);
    }
    if (this.#payoutCreds) {
      secrets.push(this.#payoutCreds.apiSecret, this.#payoutCreds.apiKey);
    }
    return secrets;
  }

  #resolveCredentials(kind: "payment" | "payout" | "any"): CredentialPair {
    if (kind === "payment") {
      if (this.#paymentCreds) return this.#paymentCreds;
      throw new PaymosConfigurationError(
        "Payment endpoints require a Paymos Payment API key (pk_test_* or pk_live_*).",
      );
    }
    if (kind === "payout") {
      if (this.#payoutCreds) return this.#payoutCreds;
      throw new PaymosConfigurationError(
        "Payout endpoints require a Paymos Payout API key (rk_test_* or rk_live_*). Configure payoutApiKey and payoutApiSecret.",
      );
    }
    const creds = this.#paymentCreds ?? this.#payoutCreds;
    if (!creds) {
      throw new PaymosConfigurationError("No Paymos API credentials configured.");
    }
    return creds;
  }

  toJSON(): Record<string, unknown> {
    return {
      baseUrl: this.baseUrl,
      hasPaymentCredentials: this.hasPaymentCredentials,
      hasPayoutCredentials: this.hasPayoutCredentials,
      timeoutMs: this.#timeoutMs,
      maxResponseBytes: this.#maxResponseBytes,
    };
  }

  [CUSTOM_INSPECT_SYMBOL](): Record<string, unknown> {
    return this.toJSON();
  }

  /**
   * Executes an HTTP request against the Paymos Merchant API (`/v1/*`).
   * Requests are HMAC-SHA256 signed unless `options.authenticated === false` (e.g. `GET /v1/time`).
   * Retries idempotent methods on transport errors and 5xx, and retries 429 on GET/HEAD/OPTIONS/POST.
   */
  async request<T>(method: string, path: string, options?: RawRequestOptions): Promise<T> {
    if (
      typeof method !== "string" ||
      method.length === 0 ||
      /[\u0000-\u001f\u007f\s]/.test(method) ||
      !/^[A-Za-z]+$/.test(method)
    ) {
      throw new TypeError(
        "HTTP method must be a non-empty ASCII token without whitespace or control characters.",
      );
    }
    if (
      typeof path !== "string" ||
      !path.startsWith("/") ||
      /[?#\\\s\u0000-\u001f\u007f]/.test(path) ||
      /(?:^|\/)\.\.?(?:\/|$)/.test(path) ||
      ENCODED_TRAVERSAL_RE.test(path)
    ) {
      throw new TypeError(
        "Request path must start with '/' and must not contain traversal segments, backslashes, '?', '#', whitespace, or control characters.",
      );
    }

    const authenticated = options?.authenticated !== false;
    const creds = authenticated ? this.#resolveCredentials(options?.credentialKind ?? "any") : null;
    const secrets = this.#allSecrets();
    const upperMethod = method.toUpperCase();
    const query = normalizeRawQueryString(options?.query);

    const bodyText = options?.body === undefined ? "" : JSON.stringify(options.body);
    const externalSignal = options?.signal;
    const url = `${this.baseUrl}${path}${query}`;
    let attempt = 0;

    while (true) {
      if (externalSignal?.aborted) {
        throw createAbortError(externalSignal);
      }

      const headers = new Headers({
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      });

      if (creds) {
        const timestamp = Math.floor(this.#clock() / 1000).toString();
        const signed = await signRequest({
          apiKey: creds.apiKey,
          apiSecret: creds.apiSecret,
          timestamp,
          method: upperMethod,
          path,
          query,
          body: bodyText,
        });
        headers.set("Authorization", signed.authorization);
        headers.set(PAYMOS_TIMESTAMP_HEADER, signed.timestamp);
      }

      if (bodyText !== "") {
        headers.set("Content-Type", "application/json");
      }

      const { signal, cleanup } = createAttemptSignal(this.#timeoutMs, externalSignal);
      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method: upperMethod,
          headers,
          signal,
          redirect: "error",
        };
        if (bodyText !== "") {
          init.body = bodyText;
        }

        const fetchFn = this.#fetchImpl;
        const response = await fetchFn(url, init);
        if (externalSignal?.aborted) {
          await response.body?.cancel().catch(() => undefined);
          throw createAbortError(externalSignal);
        }

        // Fail closed on 3xx responses even if a custom fetch ignores redirect: "error".
        if (response.status >= 300 && response.status < 400) {
          await response.body?.cancel().catch(() => undefined);
          throw new PaymosError(
            `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
          );
        }

        if (shouldRetryStatus(upperMethod, response.status) && attempt < this.#maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers.get("retry-after"),
            this.#clock(),
            this.#maxRetryDelayMs,
          );
          await response.body?.cancel().catch(() => undefined);
          attempt += 1;
          retryDelayMs = Math.min(
            Math.max(backoffMs(this.#baseDelayMs, attempt, this.#maxRetryDelayMs), retryAfter ?? 0),
            this.#maxRetryDelayMs,
          );
        } else {
          let responseText: string;
          try {
            responseText = await readBoundedResponseText(response, this.#maxResponseBytes);
          } catch (error) {
            if (externalSignal?.aborted) {
              throw createAbortError(externalSignal);
            }
            if (error instanceof PaymosError) throw error;
            throw new PaymosError(
              `Paymos request failed while reading response: ${formatError(error, secrets)}`,
              { cause: error, secrets },
            );
          }

          if (!response.ok) {
            throw buildApiError(response.status, responseText, response.headers, secrets);
          }

          if (responseText === "") {
            return {} as T;
          }

          try {
            return JSON.parse(responseText) as T;
          } catch (error) {
            throw new PaymosError("Paymos API returned invalid JSON.", {
              cause: error,
              secrets,
            });
          }
        }
      } catch (error) {
        if (externalSignal?.aborted) {
          throw createAbortError(externalSignal);
        }
        if (error instanceof PaymosError) throw error;
        if (attempt >= this.#maxRetries || !isIdempotentMethod(upperMethod)) {
          throw new PaymosError(`Paymos request failed: ${formatError(error, secrets)}`, {
            cause: error,
            secrets,
          });
        }
        attempt += 1;
        retryDelayMs = backoffMs(this.#baseDelayMs, attempt, this.#maxRetryDelayMs);
      } finally {
        cleanup();
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await this.#sleep(retryDelayMs, externalSignal);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Invoices
  // ---------------------------------------------------------------------------

  /**
   * Creates an invoice via `POST /v1/invoices`.
   * Fiat-priced invoices automatically omit `network` on the wire.
   */
  createInvoice(input: CreateInvoiceInput, options?: RequestCallOptions): Promise<Invoice> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Invoice input is required.");
    }
    const projectId = requireNonEmptyField(input.project_id, "project_id");
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Invoice amount must be a positive decimal string (e.g. '47.00').");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 128
    ) {
      throw new TypeError(
        "external_order_id must be a non-empty string of 1 to 128 UTF-16 code units.",
      );
    }
    const externalOrderId = input.external_order_id.trim();

    const payload: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (input.network !== undefined && input.network !== null) {
      if (typeof input.network !== "string") {
        throw new TypeError("network must be a string or null.");
      }
      // Fiat-priced invoices MUST omit `network`; only crypto-priced invoices may pin a deposit network.
      if (isAcceptedCryptoAsset(currency) && input.network.trim() !== "") {
        payload.network = input.network.trim().toUpperCase();
      }
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        !Number.isInteger(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new TypeError("customer_fee_percent must be an integer between 0 and 100.");
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (input.client_id !== undefined && input.client_id !== null) {
      if (typeof input.client_id !== "string") {
        throw new TypeError("client_id must be a string or null.");
      }
      if (input.client_id.trim() !== "") {
        payload.client_id = input.client_id.trim();
      }
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new TypeError("products must contain between 1 and 50 items when provided.");
        }
        payload.products = input.products.map(normalizeInvoiceProduct);
      } else {
        throw new TypeError("products must be an array or null.");
      }
    }

    return this.request<Invoice>("POST", "/v1/invoices", {
      body: payload,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Fetches an invoice by ID via `GET /v1/invoices/{id}`.
   */
  getInvoice(invoiceId: string, options?: RequestCallOptions): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    return this.request<Invoice>("GET", `/v1/invoices/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Lists invoices via `GET /v1/invoices` with RFC 3986 sorted query parameters.
   */
  listInvoices(
    params: ListInvoicesParams = {},
    options?: RequestCallOptions,
  ): Promise<InvoiceListPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      limit: params.limit,
      cursor: params.cursor,
      status: params.status && params.status.length > 0 ? params.status : undefined,
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
    });
    return this.request<InvoiceListPage>("GET", "/v1/invoices", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Cancels an invoice via `POST /v1/invoices/{id}/cancel`.
   * Requires a non-empty `reason` of 1–500 UTF-16 code units.
   */
  cancelInvoice(invoiceId: string, reason: string, options?: RequestCallOptions): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    const validReason = validateReason(reason);
    return this.request<Invoice>("POST", `/v1/invoices/${segment}/cancel`, {
      body: { reason: validReason },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Selects a payment asset and deposit network for a Host-to-Host invoice via
   * `POST /v1/invoices/{id}/confirm-payment`.
   */
  confirmInvoicePayment(
    invoiceId: string,
    input: ConfirmInvoicePaymentInput,
    options?: RequestCallOptions,
  ): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    if (!input || typeof input !== "object") {
      throw new TypeError("Confirm invoice payment input is required.");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    const network = requireNonEmptyField(input.network, "network").toUpperCase();
    return this.request<Invoice>("POST", `/v1/invoices/${segment}/confirm-payment`, {
      body: { currency, network },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Sandbox-only helper to simulate an invoice payment transition via
   * `POST /v1/sandbox/invoices/{id}/simulate-payment`.
   */
  simulateInvoicePayment(
    invoiceId: string,
    stage: SimulateInvoiceStage,
    options?: RequestCallOptions,
  ): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    if (typeof stage !== "string" || !SIMULATE_INVOICE_STAGE_SET.has(stage)) {
      throw new TypeError(
        `stage must be one of: ${PAYMOS_SIMULATE_INVOICE_STAGES.join(", ")}.`,
      );
    }
    return this.request<Invoice>("POST", `/v1/sandbox/invoices/${segment}/simulate-payment`, {
      body: { stage },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Payment Channels & Deposits
  // ---------------------------------------------------------------------------

  /**
   * Creates or fetches an idempotent Payment Channel via `POST /v1/payment-channels`.
   */
  createPaymentChannel(
    input: CreatePaymentChannelInput,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Payment channel input is required.");
    }
    const projectId = requireNonEmptyField(input.project_id, "project_id");
    const externalId = requireNonEmptyField(input.external_id, "external_id");

    return this.request<PaymentChannel>("POST", "/v1/payment-channels", {
      body: {
        project_id: projectId,
        external_id: externalId,
      },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Fetches a Payment Channel by ID via `GET /v1/payment-channels/{id}`.
   */
  getPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    return this.request<PaymentChannel>("GET", `/v1/payment-channels/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Lists Payment Channels via `GET /v1/payment-channels`.
   */
  listPaymentChannels(
    params: ListPaymentChannelsParams = {},
    options?: RequestCallOptions,
  ): Promise<PaymentChannelListPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      external_id: params.external_id?.trim() || undefined,
      status: params.status && params.status.length > 0 ? params.status : undefined,
      limit: params.limit,
      cursor: params.cursor,
    });
    return this.request<PaymentChannelListPage>("GET", "/v1/payment-channels", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Blocks a Payment Channel via `POST /v1/payment-channels/{id}/block` (empty body).
   */
  blockPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    return this.request<PaymentChannel>("POST", `/v1/payment-channels/${segment}/block`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Unblocks a Payment Channel via `POST /v1/payment-channels/{id}/unblock` (empty body).
   */
  unblockPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    return this.request<PaymentChannel>("POST", `/v1/payment-channels/${segment}/unblock`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Sandbox-only helper to simulate a Payment Channel deposit via
   * `POST /v1/sandbox/payment-channels/{id}/simulate-deposit`.
   */
  simulatePaymentChannelDeposit(
    paymentChannelId: string,
    input: SimulatePaymentChannelDepositInput,
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDeposit> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    if (!input || typeof input !== "object") {
      throw new TypeError("Simulate deposit input is required.");
    }
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Deposit amount must be a positive decimal string (e.g. '10.50').");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    const network = requireNonEmptyField(input.network, "network").toUpperCase();
    const payload: Record<string, unknown> = { amount, currency, network };
    if (input.stage !== undefined) {
      if (typeof input.stage !== "string" || !SIMULATE_DEPOSIT_STAGE_SET.has(input.stage)) {
        throw new TypeError(
          `stage must be one of: ${PAYMOS_SIMULATE_DEPOSIT_STAGES.join(", ")}.`,
        );
      }
      payload.stage = input.stage;
    }
    return this.request<PaymentChannelDeposit>(
      "POST",
      `/v1/sandbox/payment-channels/${segment}/simulate-deposit`,
      {
        body: payload,
        signal: options?.signal,
        credentialKind: "payment",
      },
    );
  }

  /**
   * Reads a cursor page of confirmed Payment Channel deposits via `GET /v1/payment-channel-deposits`.
   */
  listPaymentChannelDeposits(
    params: ListPaymentChannelDepositsParams = {},
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDepositFeedPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      payment_channel_id: params.payment_channel_id?.trim() || undefined,
      confirmed_from: params.confirmed_from,
      limit: params.limit,
      cursor: params.cursor,
    });
    return this.request<PaymentChannelDepositFeedPage>("GET", "/v1/payment-channel-deposits", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Fetches a Payment Channel deposit by ID via `GET /v1/payment-channel-deposits/{id}`.
   */
  getPaymentChannelDeposit(
    depositId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDeposit> {
    const segment = encodePathSegment(depositId, "deposit_id");
    return this.request<PaymentChannelDeposit>("GET", `/v1/payment-channel-deposits/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Refunds
  // ---------------------------------------------------------------------------

  /**
   * Creates a server-calculated invoice refund via `POST /v1/refunds`.
   * Requires `invoice_id`, `mode` (`"full"` or `"overpayment"`), and `external_order_id` (1–200 UTF-16 code units).
   */
  createRefund(input: CreateRefundInput, options?: RequestCallOptions): Promise<Refund> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Refund input is required.");
    }
    const rawRecord = input as unknown as Record<string, unknown>;
    for (const forbidden of FORBIDDEN_REFUND_FIELDS) {
      if (rawRecord[forbidden] !== undefined) {
        throw new TypeError(
          `Refund field '${forbidden}' is rejected by the Paymos API; refund amounts and destinations are server-calculated.`,
        );
      }
    }
    const invoiceId = requireNonEmptyField(input.invoice_id, "invoice_id");
    if (input.mode !== "full" && input.mode !== "overpayment") {
      throw new TypeError("Refund mode must be 'full' or 'overpayment'.");
    }
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new TypeError(
        "Refund external_order_id must be a non-empty string of 1 to 200 UTF-16 code units.",
      );
    }

    return this.request<Refund>("POST", "/v1/refunds", {
      body: {
        invoice_id: invoiceId,
        mode: input.mode,
        external_order_id: input.external_order_id.trim(),
      },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Fetches a refund by ID via `GET /v1/refunds/{id}`.
   */
  getRefund(refundId: string, options?: RequestCallOptions): Promise<Refund> {
    const segment = encodePathSegment(refundId, "refund_id");
    return this.request<Refund>("GET", `/v1/refunds/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Lists refunds via `GET /v1/refunds`.
   */
  listRefunds(
    params: ListRefundsParams = {},
    options?: RequestCallOptions,
  ): Promise<RefundListPage> {
    const query = buildCanonicalQuery({
      invoice_id: params.invoice_id?.trim() || undefined,
      status: params.status && params.status.length > 0 ? params.status : undefined,
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request<RefundListPage>("GET", "/v1/refunds", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  /**
   * Sandbox-only helper to simulate a terminal refund status via
   * `POST /v1/sandbox/refunds/{id}/simulate`.
   */
  simulateRefund(
    refundId: string,
    status: SimulateRefundStatus,
    options?: RequestCallOptions,
  ): Promise<Refund> {
    const segment = encodePathSegment(refundId, "refund_id");
    if (typeof status !== "string" || !SIMULATE_REFUND_STATUS_SET.has(status)) {
      throw new TypeError(
        `status must be one of: ${PAYMOS_SIMULATE_REFUND_STATUSES.join(", ")}.`,
      );
    }
    return this.request<Refund>("POST", `/v1/sandbox/refunds/${segment}/simulate`, {
      body: { status },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payout API (rk_*) — Balances & Withdrawals
  // ---------------------------------------------------------------------------

  /**
   * Fetches unified per-asset merchant balances via `GET /v1/balances` (requires Payout `rk_*` credentials).
   */
  getBalances(options?: RequestCallOptions): Promise<Balance[]> {
    return this.request<Balance[]>("GET", "/v1/balances", {
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  /**
   * Creates a single-recipient withdrawal via `POST /v1/withdrawals` (requires Payout `rk_*` credentials).
   * Supports 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).
   */
  createWithdrawal(
    input: CreateWithdrawalInput,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Withdrawal input is required.");
    }
    const destinationAddress = requireNonEmptyField(
      input.destination_address,
      "destination_address",
    );
    const network = requireNonEmptyField(input.network, "network").toUpperCase();
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Withdrawal amount must be a positive decimal string (e.g. '25.00').");
    }
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new TypeError(
        "Withdrawal external_order_id must be a non-empty string of 1 to 200 UTF-16 code units.",
      );
    }
    const externalOrderId = input.external_order_id.trim();

    return this.request<Withdrawal>("POST", "/v1/withdrawals", {
      body: {
        destination_address: destinationAddress,
        network,
        currency,
        amount,
        external_order_id: externalOrderId,
      },
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  /**
   * Fetches a withdrawal by ID via `GET /v1/withdrawals/{id}` (requires Payout `rk_*` credentials).
   */
  getWithdrawal(withdrawalId: string, options?: RequestCallOptions): Promise<Withdrawal> {
    const segment = encodePathSegment(withdrawalId, "withdrawal_id");
    return this.request<Withdrawal>("GET", `/v1/withdrawals/${segment}`, {
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  /**
   * Lists withdrawals via `GET /v1/withdrawals` (requires Payout `rk_*` credentials).
   */
  listWithdrawals(
    params: ListWithdrawalsParams = {},
    options?: RequestCallOptions,
  ): Promise<WithdrawalListPage> {
    const query = buildCanonicalQuery({
      status: params.status && params.status.length > 0 ? params.status : undefined,
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request<WithdrawalListPage>("GET", "/v1/withdrawals", {
      query,
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  /**
   * Cancels a withdrawal via `POST /v1/withdrawals/{id}/cancel` (requires Payout `rk_*` credentials).
   * Requires a non-empty `reason` of 1–500 UTF-16 code units.
   */
  cancelWithdrawal(
    withdrawalId: string,
    reason: string,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    const segment = encodePathSegment(withdrawalId, "withdrawal_id");
    const validReason = validateReason(reason);
    return this.request<Withdrawal>("POST", `/v1/withdrawals/${segment}/cancel`, {
      body: { reason: validReason },
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  /**
   * Sandbox-only helper to simulate withdrawal completion via
   * `POST /v1/sandbox/withdrawals/{id}/simulate-completion` (empty body; requires Payout `rk_*` credentials).
   */
  simulateWithdrawalCompletion(
    withdrawalId: string,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    const segment = encodePathSegment(withdrawalId, "withdrawal_id");
    return this.request<Withdrawal>(
      "POST",
      `/v1/sandbox/withdrawals/${segment}/simulate-completion`,
      {
        signal: options?.signal,
        credentialKind: "payout",
      },
    );
  }

  // ---------------------------------------------------------------------------
  // System API (unauthenticated)
  // ---------------------------------------------------------------------------

  /**
   * Fetches Paymos server time via unauthenticated `GET /v1/time`.
   * Sends neither `Authorization` nor `X-Request-Timestamp` so clock-drifted callers can sync safely.
   */
  getTime(options?: RequestCallOptions): Promise<ServerTimeResponse> {
    return this.request<ServerTimeResponse>("GET", "/v1/time", {
      signal: options?.signal,
      authenticated: false,
    });
  }
}

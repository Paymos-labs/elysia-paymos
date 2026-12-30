import { Elysia } from "elysia";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  inferExpectedIsTestFromWebhookSecret,
  parseWebhookSignatureHeader,
  verifyWebhookSignatureWithMatchedSecret,
  type WebhookVerificationFailureReason,
} from "./crypto.js";
import { PaymosConfigurationError } from "./errors.js";
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  type PaymosWebhookEvent,
} from "./types.js";

export const DEFAULT_WEBHOOK_PATH = "/webhooks/paymos";

export type PaymosWebhookErrorCode =
  | WebhookVerificationFailureReason
  | "missing_signature"
  | "environment_mismatch"
  | "payload_too_large"
  | "invalid_utf8"
  | "invalid_json"
  | "invalid_payload"
  | "webhook_handler_error";

export interface PaymosWebhookErrorContext {
  readonly status: 400 | 401 | 403 | 413 | 500;
  readonly code: PaymosWebhookErrorCode;
  readonly message: string;
  readonly reason?: WebhookVerificationFailureReason;
}

export interface PaymosWebhookVerificationMetadata {
  readonly timestamp: number;
  readonly matchedSignature: string;
  readonly matchedIndex: number;
  readonly signatureCount: number;
  readonly skewSeconds: number;
}

export interface PaymosWebhookHandlerContext {
  readonly request: Request;
  readonly headers: Record<string, string | undefined>;
  readonly set: {
    headers: Record<string, string | number>;
    status?: number | string;
  };
  readonly rawBody: string;
  readonly rawBytes: Uint8Array;
  readonly verification: PaymosWebhookVerificationMetadata;
}

export type PaymosWebhookSecretResolver =
  | string
  | readonly string[]
  | null
  | undefined
  | ((context: {
      readonly request: Request;
      readonly headers: Record<string, string | undefined>;
    }) =>
      | string
      | readonly string[]
      | null
      | undefined
      | Promise<string | readonly string[] | null | undefined>);

export type PaymosWebhookEventHandler<TData = Record<string, unknown>> = (
  event: PaymosWebhookEvent<TData>,
  context: PaymosWebhookHandlerContext,
) => unknown | Promise<unknown>;

export interface PaymosWebhookPluginOptions<TData = Record<string, unknown>> {
  /** Route path for Paymos webhook deliveries. Defaults to `"/webhooks/paymos"`. */
  path?: string;
  /**
   * Paymos webhook signing secret (`whsec_*`), or an async resolver function.
   * Fails closed with HTTP `401` if empty, whitespace-only, or omitted.
   */
  webhookSecret?: PaymosWebhookSecretResolver;
  /** Allowed clock skew / replay window in seconds (`0..86400`). Defaults to `300`. */
  toleranceSeconds?: number;
  /** Header carrying the Paymos signature (RFC 7230 token). Defaults to `"X-Webhook-Signature"`. */
  signatureHeader?: string;
  /** Maximum webhook body size in bytes before rejecting with HTTP `413`. Defaults to `1048576` (1 MiB). */
  maxBodyBytes?: number;
  /** Optional deterministic clock returning Unix seconds (or fixed number) for tests. */
  nowSeconds?: number | (() => number);
  /** Custom Elysia plugin name. Defaults to `"@paymos/elysia/webhook"`. */
  name?: string;
  /** Custom Elysia plugin deduplication seed. Defaults to the configured route `path`. */
  seed?: unknown;
  /**
   * Invoked ONLY after exact raw-body `X-Webhook-Signature` verification, JSON object parsing,
   * and envelope validation succeed. Returning `undefined` responds with HTTP `200 { received: true }`.
   */
  onEvent: PaymosWebhookEventHandler<TData>;
  /** Optional custom error responder for `400` / `401` / `413` / `500` webhook failures. */
  onError?: (
    error: PaymosWebhookErrorContext,
    context: {
      readonly request: Request;
      readonly headers: Record<string, string | undefined>;
    },
  ) => Response | Promise<Response>;
}

const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#";

type WebhookProblemStatus = PaymosWebhookErrorContext["status"];

const HTTP_TITLES: Readonly<Record<WebhookProblemStatus, string>> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  413: "Payload Too Large",
  500: "Internal Server Error",
};

interface PublicWebhookProblem {
  readonly code: string;
  readonly detail: string;
}

const DEFAULT_SIGNATURE_PROBLEM: PublicWebhookProblem = {
  code: "invalid_signature",
  detail: "Webhook signature verification failed.",
};

const PUBLIC_WEBHOOK_PROBLEMS: Readonly<Record<PaymosWebhookErrorCode, PublicWebhookProblem>> = {
  // Mask internal configuration, clock, and body-type failures on default 401 responses.
  empty_secret: DEFAULT_SIGNATURE_PROBLEM,
  invalid_tolerance: DEFAULT_SIGNATURE_PROBLEM,
  invalid_timestamp: DEFAULT_SIGNATURE_PROBLEM,
  invalid_body: DEFAULT_SIGNATURE_PROBLEM,
  signature_mismatch: DEFAULT_SIGNATURE_PROBLEM,
  missing_signature: {
    code: "missing_signature",
    detail: "Missing webhook signature header.",
  },
  malformed_header: {
    code: "malformed_header",
    detail: "Malformed webhook signature header.",
  },
  timestamp_skew: {
    code: "timestamp_skew",
    detail: "Webhook timestamp is outside the allowed replay window.",
  },
  environment_mismatch: {
    code: "environment_mismatch",
    detail: "Webhook event environment does not match the signing secret environment.",
  },
  payload_too_large: {
    code: "payload_too_large",
    detail: "Webhook payload exceeds the maximum allowed size.",
  },
  invalid_utf8: {
    code: "invalid_utf8",
    detail: "Webhook body is not valid UTF-8.",
  },
  invalid_json: {
    code: "invalid_json",
    detail: "Webhook body is not valid JSON.",
  },
  invalid_payload: {
    code: "invalid_payload",
    detail: "Invalid webhook payload.",
  },
  webhook_handler_error: {
    code: "webhook_handler_error",
    detail: "Webhook handler failed.",
  },
};

function resolvePublicWebhookProblem(
  status: WebhookProblemStatus,
  code: PaymosWebhookErrorCode,
): PublicWebhookProblem {
  if (Object.prototype.hasOwnProperty.call(PUBLIC_WEBHOOK_PROBLEMS, code)) {
    return PUBLIC_WEBHOOK_PROBLEMS[code];
  }
  if (status === 401) {
    return DEFAULT_SIGNATURE_PROBLEM;
  }
  if (status === 403) {
    return PUBLIC_WEBHOOK_PROBLEMS.environment_mismatch;
  }
  if (status === 413) {
    return PUBLIC_WEBHOOK_PROBLEMS.payload_too_large;
  }
  if (status === 400) {
    return PUBLIC_WEBHOOK_PROBLEMS.invalid_payload;
  }
  return PUBLIC_WEBHOOK_PROBLEMS.webhook_handler_error;
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("Webhook payload exceeds the maximum allowed size.");
    this.name = "PayloadTooLargeError";
  }
}

async function cancelBodySafely(request: Request): Promise<void> {
  if (request.body && !request.bodyUsed) {
    await request.body.cancel().catch(() => undefined);
  }
}

async function readBoundedRawBytes(request: Request, maxBodyBytes: number): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    if (Number(contentLengthHeader.trim()) > maxBodyBytes) {
      await cancelBodySafely(request);
      throw new PayloadTooLargeError();
    }
  }

  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBodyBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PayloadTooLargeError();
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return combined;
  }

  const buffer = new Uint8Array(await request.arrayBuffer());
  if (buffer.byteLength > maxBodyBytes) {
    throw new PayloadTooLargeError();
  }
  return buffer;
}

function isValidWebhookEnvelope(value: unknown): value is PaymosWebhookEvent {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (typeof obj.event_id !== "string" || obj.event_id.trim() === "") {
    return false;
  }
  if (typeof obj.event_type !== "string" || obj.event_type.trim() === "") {
    return false;
  }
  if (
    typeof obj.version !== "number" ||
    !Number.isSafeInteger(obj.version) ||
    obj.version < 1
  ) {
    return false;
  }
  if (
    typeof obj.occurred_at !== "number" ||
    !Number.isSafeInteger(obj.occurred_at) ||
    obj.occurred_at < 0
  ) {
    return false;
  }
  if (obj.data === null || typeof obj.data !== "object" || Array.isArray(obj.data)) {
    return false;
  }
  return true;
}

function problemResponse(
  status: WebhookProblemStatus,
  code: string,
  detail: string,
): Response {
  const title = HTTP_TITLES[status] ?? "Internal Server Error";
  return new Response(
    JSON.stringify({
      type: `${PAYMOS_PROBLEM_TYPE_BASE}${code}`,
      title,
      status,
      detail,
      code,
    }),
    {
      status,
      headers: {
        "content-type": "application/problem+json; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      },
    },
  );
}

async function respondWithError(
  error: PaymosWebhookErrorContext,
  request: Request,
  headers: Record<string, string | undefined>,
  onError?: PaymosWebhookPluginOptions["onError"],
): Promise<Response> {
  if (onError) {
    try {
      const response = await onError(error, { request, headers });
      if (response !== undefined && response !== null) {
        return response;
      }
    } catch {
      const fallback = resolvePublicWebhookProblem(error.status, error.code);
      return problemResponse(error.status, fallback.code, fallback.detail);
    }
  }
  const problem = resolvePublicWebhookProblem(error.status, error.code);
  return problemResponse(error.status, problem.code, problem.detail);
}

/**
 * Official Elysia plugin that mounts a dedicated verified Paymos webhook route
 * (default `POST /webhooks/paymos`).
 *
 * Uses a route-local custom parser (`parse: () => true`) so Elysia skips default body parsing
 * cleanly in both AOT (`aot: true`) and dynamic (`aot: false`) modes as well as alongside
 * global `.onParse()` hooks. Exact raw request bytes are read with a strict `maxBodyBytes`
 * streaming bound (returning HTTP `413` if exceeded) and verified via Web Crypto HMAC-SHA256
 * before UTF-8 decoding, JSON parsing, and envelope validation—leaving sibling routes untouched.
 */
export function paymosWebhook<TData = Record<string, unknown>>(
  options: PaymosWebhookPluginOptions<TData>,
) {
  if (!options || typeof options !== "object" || typeof options.onEvent !== "function") {
    throw new PaymosConfigurationError(
      "paymosWebhook() requires an onEvent(event, context) callback.",
    );
  }

  const routePath = options.path ?? DEFAULT_WEBHOOK_PATH;
  if (
    typeof routePath !== "string" ||
    !routePath.startsWith("/") ||
    /[?#\s\u0000-\u001f\u007f]/.test(routePath)
  ) {
    throw new PaymosConfigurationError(
      'paymosWebhook() path must be a non-empty string starting with "/" without query, hash, whitespace, or control characters.',
    );
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigurationError("paymosWebhook() maxBodyBytes must be a positive integer.");
  }

  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `paymosWebhook() toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  let headerName = PAYMOS_WEBHOOK_SIGNATURE_HEADER;
  if (options.signatureHeader !== undefined) {
    if (
      typeof options.signatureHeader !== "string" ||
      !RFC7230_TOKEN_RE.test(options.signatureHeader)
    ) {
      throw new PaymosConfigurationError(
        "paymosWebhook() signatureHeader must be a non-empty RFC 7230 HTTP header token.",
      );
    }
    headerName = options.signatureHeader;
  }

  const pluginName = options.name ?? "@paymos/elysia/webhook";
  if (typeof pluginName !== "string" || pluginName.trim() === "") {
    throw new PaymosConfigurationError("paymosWebhook() name must be a non-empty string.");
  }
  const seed = options.seed ?? routePath;

  return new Elysia({ name: pluginName, seed }).post(
    routePath,
    async ({ request, headers, set }) => {
      // 1. Fail closed when webhookSecret is missing or empty before reading body.
      let resolvedSecret: string | readonly string[] | null | undefined;
      try {
        resolvedSecret =
          typeof options.webhookSecret === "function"
            ? await options.webhookSecret({ request, headers })
            : options.webhookSecret;
      } catch {
        resolvedSecret = undefined;
      }

      const hasValidSecret =
        (typeof resolvedSecret === "string" && resolvedSecret.trim() !== "") ||
        (Array.isArray(resolvedSecret) &&
          resolvedSecret.length > 0 &&
          resolvedSecret.every((item) => typeof item === "string" && item.trim() !== ""));

      if (!hasValidSecret) {
        await cancelBodySafely(request);
        return respondWithError(
          {
            status: 401,
            code: "empty_secret",
            reason: "empty_secret",
            message: "Webhook signing secret is not configured.",
          },
          request,
          headers,
          options.onError,
        );
      }

      // 2. Reject obviously oversized declared Content-Length before reading any bytes.
      const contentLengthHeader = request.headers.get("content-length");
      if (
        contentLengthHeader !== null &&
        /^\d+$/.test(contentLengthHeader.trim()) &&
        Number(contentLengthHeader.trim()) > maxBodyBytes
      ) {
        await cancelBodySafely(request);
        return respondWithError(
          {
            status: 413,
            code: "payload_too_large",
            message: "Webhook payload exceeds the maximum allowed size.",
          },
          request,
          headers,
          options.onError,
        );
      }

      // 3. Fail closed on missing or structurally malformed signature header before reading body.
      const signatureHeader = request.headers.get(headerName);
      if (!signatureHeader || signatureHeader.trim() === "") {
        await cancelBodySafely(request);
        return respondWithError(
          {
            status: 401,
            code: "missing_signature",
            message: `Missing ${headerName} header.`,
          },
          request,
          headers,
          options.onError,
        );
      }

      const parsedHeader = parseWebhookSignatureHeader(signatureHeader);
      if (!parsedHeader) {
        await cancelBodySafely(request);
        return respondWithError(
          {
            status: 401,
            code: "malformed_header",
            reason: "malformed_header",
            message: `Malformed ${headerName} header.`,
          },
          request,
          headers,
          options.onError,
        );
      }

      // 4. Determine reference clock and reject out-of-window replay timestamps BEFORE reading body.
      let nowSeconds: number;
      if (typeof options.nowSeconds === "function") {
        try {
          nowSeconds = options.nowSeconds();
        } catch {
          await cancelBodySafely(request);
          return respondWithError(
            {
              status: 401,
              code: "invalid_timestamp",
              reason: "invalid_timestamp",
              message: "Reference Unix timestamp could not be determined.",
            },
            request,
            headers,
            options.onError,
          );
        }
      } else {
        nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
      }

      if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
        await cancelBodySafely(request);
        return respondWithError(
          {
            status: 401,
            code: "invalid_timestamp",
            reason: "invalid_timestamp",
            message: "Reference Unix timestamp must be a non-negative integer.",
          },
          request,
          headers,
          options.onError,
        );
      }

      const preCheckSkew = Math.abs(nowSeconds - parsedHeader.timestamp);
      if (preCheckSkew > toleranceSeconds) {
        await cancelBodySafely(request);
        return respondWithError(
          {
            status: 401,
            code: "timestamp_skew",
            reason: "timestamp_skew",
            message: `Webhook timestamp skew (${preCheckSkew}s) exceeds the ${toleranceSeconds}s replay window.`,
          },
          request,
          headers,
          options.onError,
        );
      }

      // 5. Read exact raw bytes with strict streaming maxBodyBytes bound (returns 413 if exceeded).
      let rawBytes: Uint8Array;
      try {
        rawBytes = await readBoundedRawBytes(request, maxBodyBytes);
      } catch (error) {
        if (error instanceof PayloadTooLargeError) {
          return respondWithError(
            {
              status: 413,
              code: "payload_too_large",
              message: "Webhook payload exceeds the maximum allowed size.",
            },
            request,
            headers,
            options.onError,
          );
        }
        return respondWithError(
          {
            status: 400,
            code: "invalid_payload",
            message: "Unable to read webhook request body.",
          },
          request,
          headers,
          options.onError,
        );
      }

      // 6. Verify HMAC-SHA256 over the exact raw bytes (supports dual-v1 rotation + replay window).
      let verification: Awaited<ReturnType<typeof verifyWebhookSignatureWithMatchedSecret>>;
      try {
        verification = await verifyWebhookSignatureWithMatchedSecret({
          secret: resolvedSecret,
          signatureHeader,
          rawBody: rawBytes,
          nowSeconds,
          toleranceSeconds,
        });
      } catch {
        return respondWithError(
          {
            status: 401,
            code: "signature_mismatch",
            reason: "signature_mismatch",
            message: DEFAULT_SIGNATURE_PROBLEM.detail,
          },
          request,
          headers,
          options.onError,
        );
      }

      if (!verification.valid) {
        const { reason } = verification;
        const publicProblem = resolvePublicWebhookProblem(401, reason);
        return respondWithError(
          {
            status: 401,
            code: reason,
            reason,
            message: publicProblem.detail,
          },
          request,
          headers,
          options.onError,
        );
      }

      // 7. Strictly decode UTF-8, parse JSON object, and validate Paymos webhook envelope.
      let rawBody: string;
      try {
        rawBody = strictUtf8Decoder.decode(rawBytes);
      } catch {
        return respondWithError(
          {
            status: 400,
            code: "invalid_utf8",
            message: "Webhook body is not valid UTF-8.",
          },
          request,
          headers,
          options.onError,
        );
      }

      let parsed: unknown;
      try {
        const jsonText = rawBody.startsWith("\uFEFF") ? rawBody.slice(1) : rawBody;
        parsed = JSON.parse(jsonText);
      } catch {
        return respondWithError(
          {
            status: 400,
            code: "invalid_json",
            message: "Webhook body is not valid JSON.",
          },
          request,
          headers,
          options.onError,
        );
      }

      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        return respondWithError(
          {
            status: 400,
            code: "invalid_payload",
            message: "Webhook payload must be a JSON object.",
          },
          request,
          headers,
          options.onError,
        );
      }

      if (!isValidWebhookEnvelope(parsed)) {
        return respondWithError(
          {
            status: 400,
            code: "invalid_payload",
            message:
              "Webhook payload is missing required envelope fields (event_id, event_type, version, occurred_at, data).",
          },
          request,
          headers,
          options.onError,
        );
      }

      // 7b. Enforce explicit signing-secret prefix (`whsec_live_` / `whsec_test_`) vs strict boolean `data.is_test`.
      const expectedIsTest = inferExpectedIsTestFromWebhookSecret(verification.matchedSecret);
      if (expectedIsTest !== null) {
        const dataObj = parsed.data as Record<string, unknown>;
        const hasOwnIsTest = Object.prototype.hasOwnProperty.call(dataObj, "is_test");
        if (
          !hasOwnIsTest ||
          typeof dataObj.is_test !== "boolean" ||
          dataObj.is_test !== expectedIsTest
        ) {
          return respondWithError(
            {
              status: 403,
              code: "environment_mismatch",
              message: PUBLIC_WEBHOOK_PROBLEMS.environment_mismatch.detail,
            },
            request,
            headers,
            options.onError,
          );
        }
      }

      // 8. Invoke verified user handler.
      const handlerContext: PaymosWebhookHandlerContext = {
        request,
        headers,
        set,
        rawBody,
        rawBytes,
        verification: {
          timestamp: verification.timestamp,
          matchedSignature: verification.matchedSignature,
          matchedIndex: verification.matchedIndex,
          signatureCount: verification.signatureCount,
          skewSeconds: verification.skewSeconds,
        },
      };

      try {
        const result = await options.onEvent(parsed as PaymosWebhookEvent<TData>, handlerContext);
        if (result !== undefined) {
          return result;
        }
        return { received: true };
      } catch {
        return respondWithError(
          {
            status: 500,
            code: "webhook_handler_error",
            message: "Webhook handler failed.",
          },
          request,
          headers,
          options.onError,
        );
      }
    },
    { parse: () => true },
  );
}

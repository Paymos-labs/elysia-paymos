export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp";
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;

const MAX_WEBHOOK_HEADER_LENGTH = 8_192;
const MAX_WEBHOOK_SIGNATURES = 16;

export type QueryParamValue = string | number | readonly (string | number)[] | null | undefined;
export type QueryParamsInput = Record<string, QueryParamValue> | URLSearchParams;

export interface SignRequestInput {
  apiKey: string;
  apiSecret: string;
  timestamp: string | number;
  method: string;
  path: string;
  query?: string | QueryParamsInput;
  body?: string | Uint8Array;
}

export interface SignedRequestResult {
  readonly timestamp: string;
  readonly bodyHash: string;
  readonly stringToSign: string;
  readonly signature: string;
  readonly authorization: string;
  readonly headers: {
    readonly Authorization: string;
    readonly [PAYMOS_TIMESTAMP_HEADER]: string;
  };
}

export interface ParsedWebhookHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export interface SignWebhookInput {
  secret: string;
  timestamp: number;
  rawBody: string | Uint8Array;
  secondarySecret?: string;
}

export interface SignedWebhookResult {
  readonly timestamp: number;
  readonly signature: string;
  readonly secondarySignature?: string;
  readonly header: string;
}

export interface VerifyWebhookSignatureInput {
  secret: string | undefined | null;
  signatureHeader: string | undefined | null;
  rawBody: string | Uint8Array;
  nowSeconds?: number;
  toleranceSeconds?: number;
}

export type WebhookVerificationFailureReason =
  | "empty_secret"
  | "invalid_body"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedSignature: string;
      readonly matchedIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly skewSeconds?: number;
    };

const textEncoder = new TextEncoder();
const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const NON_PRINTABLE_OR_NON_ASCII_RE = /[^\x21-\x7e]/;
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const SAFE_HEADER_KEY_RE = /^[A-Za-z0-9_-]+$/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is required.");
  }
  return subtle;
}

function isStringOrBytes(input: unknown): input is string | Uint8Array {
  return typeof input === "string" || input instanceof Uint8Array;
}

function toBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    const encoded = textEncoder.encode(input);
    const out = new Uint8Array(encoded.byteLength);
    out.set(encoded);
    return out;
  }
  if (input instanceof Uint8Array) {
    const out = new Uint8Array(input.byteLength);
    out.set(input);
    return out;
  }
  throw new TypeError("Input must be a string or Uint8Array.");
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const chunk = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      BASE64_ALPHABET[(chunk >>> 18) & 63]! +
      BASE64_ALPHABET[(chunk >>> 12) & 63]! +
      BASE64_ALPHABET[(chunk >>> 6) & 63]! +
      BASE64_ALPHABET[chunk & 63]!;
  }
  const remaining = bytes.length - i;
  if (remaining === 1) {
    const chunk = bytes[i]! << 16;
    out += BASE64_ALPHABET[(chunk >>> 18) & 63]! + BASE64_ALPHABET[(chunk >>> 12) & 63]! + "==";
  } else if (remaining === 2) {
    const chunk = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      BASE64_ALPHABET[(chunk >>> 18) & 63]! +
      BASE64_ALPHABET[(chunk >>> 12) & 63]! +
      BASE64_ALPHABET[(chunk >>> 6) & 63]! +
      "=";
  }
  return out;
}

/**
 * Constant-time comparison for equal-length byte arrays using a full XOR accumulation loop.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * RFC 3986 percent-encoding (encodes `!`, `'`, `(`, `)`, `*` in addition to `encodeURIComponent`).
 */
export function rfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Strictly validates a single resource identifier path segment before URI interpolation.
 * Rejects empty segments, dot traversal (`.` / `..`), slashes, backslashes, `?`, `#`,
 * whitespace, control characters (including CR/LF), and percent-encoded traversal sequences.
 */
export function validatePathSegment(value: string, fieldName = "id"): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${fieldName} must be a non-empty string.`);
  }
  if (
    value === "." ||
    value === ".." ||
    /[\/\\?#\s\u0000-\u001f\u007f]/.test(value) ||
    ENCODED_TRAVERSAL_RE.test(value)
  ) {
    throw new TypeError(
      `${fieldName} contains invalid path characters (traversal, slashes, query, hash, whitespace, or control characters are forbidden).`,
    );
  }
  return value;
}

/**
 * Validates and RFC 3986-encodes a single URI path segment.
 */
export function encodePathSegment(value: string, fieldName = "id"): string {
  return rfc3986Encode(validatePathSegment(value, fieldName));
}

function normalizeQueryScalar(key: string, value: unknown): string {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Paymos query filter value for '${key}' must be a finite number.`);
    }
    return String(value);
  }
  if (typeof value !== "string") {
    throw new TypeError(`Paymos query filter value for '${key}' must be a string or finite number.`);
  }
  if (value === "") {
    throw new TypeError(`Invalid empty Paymos query filter value for: ${key}`);
  }
  return value;
}

/**
 * Builds a canonical Paymos query string with RFC 3986 encoding, sorted keys,
 * sorted repeated values, and a leading `?` when non-empty.
 */
export function buildCanonicalQuery(params: QueryParamsInput): string {
  const parts: string[] = [];

  if (params instanceof URLSearchParams) {
    const grouped = new Map<string, string[]>();
    for (const [key, value] of params.entries()) {
      if (key === "") {
        throw new TypeError("Paymos query parameter key cannot be empty.");
      }
      const list = grouped.get(key);
      if (list) {
        list.push(value);
      } else {
        grouped.set(key, [value]);
      }
    }
    for (const key of [...grouped.keys()].sort()) {
      const values = [...grouped.get(key)!].sort();
      for (const value of values) {
        if (value === "") {
          throw new TypeError(`Invalid empty Paymos query filter value for: ${key}`);
        }
        parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
      }
    }
    return parts.length === 0 ? "" : `?${parts.join("&")}`;
  }

  for (const key of Object.keys(params).sort()) {
    const raw = params[key];
    if (raw === undefined || raw === null) continue;
    if (key === "") {
      throw new TypeError("Paymos query parameter key cannot be empty.");
    }
    const values = Array.isArray(raw)
      ? raw.map((item) => normalizeQueryScalar(key, item)).sort()
      : [normalizeQueryScalar(key, raw)];
    if (values.length === 0) {
      throw new TypeError(`Paymos query filter cannot be empty: ${key}`);
    }
    for (const value of values) {
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
    }
  }

  return parts.length === 0 ? "" : `?${parts.join("&")}`;
}

/** Alias for {@link buildCanonicalQuery}. */
export const canonicalizeQuery = buildCanonicalQuery;

/**
 * Computes lowercase hex SHA-256 over exact UTF-8 or raw bytes using Web Crypto API.
 */
export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const digest = await getSubtleCrypto().digest("SHA-256", toBytes(input));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Computes the Paymos canonical request body hash.
 * Returns `""` for an empty body (never `sha256("") = e3b0c442...`).
 */
export async function computeBodyHash(body?: string | Uint8Array): Promise<string> {
  if (body === undefined) return "";
  if (typeof body === "string") {
    return body.length === 0 ? "" : sha256Hex(body);
  }
  if (body instanceof Uint8Array) {
    return body.byteLength === 0 ? "" : sha256Hex(body);
  }
  throw new TypeError("Request body must be a string, Uint8Array, or undefined.");
}

async function hmacSha256Bytes(
  secret: string | Uint8Array,
  data: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const keyBytes = toBytes(secret);
  if (keyBytes.byteLength === 0) {
    throw new TypeError("HMAC secret must be non-empty.");
  }
  const subtle = getSubtleCrypto();
  const key = await subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signatureBuffer = await subtle.sign("HMAC", key, data);
  return new Uint8Array(signatureBuffer);
}

function normalizeTimestamp(timestamp: string | number): string {
  if (typeof timestamp === "number") {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError("Request timestamp must be a non-negative integer Unix timestamp.");
    }
    return String(timestamp);
  }
  if (
    typeof timestamp !== "string" ||
    !/^\d+$/.test(timestamp) ||
    LEADING_ZERO_DIGITS_RE.test(timestamp)
  ) {
    throw new TypeError(
      "Request timestamp must be a canonical non-negative integer Unix timestamp string without leading zeros.",
    );
  }
  const parsed = Number(timestamp);
  if (!Number.isSafeInteger(parsed)) {
    throw new TypeError("Request timestamp must be a safe integer Unix timestamp.");
  }
  return timestamp;
}

export function normalizeRawQueryString(query?: string): string {
  if (query === undefined || query === "" || query === "?") return "";
  if (typeof query !== "string") {
    throw new TypeError("Request query must be a string.");
  }
  if (
    NON_PRINTABLE_OR_NON_ASCII_RE.test(query) ||
    query.includes("#") ||
    query.startsWith("??")
  ) {
    throw new TypeError(
      "Request query must contain only printable ASCII characters without whitespace, '#', or leading '??'.",
    );
  }
  const body = query.startsWith("?") ? query.slice(1) : query;
  if (body.length === 0 || body.includes("?")) {
    throw new TypeError("Request query must not contain extra '?' characters.");
  }
  return `?${body}`;
}

function normalizeQueryForSigning(query?: string | QueryParamsInput): string {
  if (query === undefined || query === "" || query === "?") return "";
  if (typeof query === "string") {
    return normalizeRawQueryString(query);
  }
  return buildCanonicalQuery(query);
}

/**
 * Signs a Paymos Merchant API request using canonical HMAC-SHA256:
 * `Authorization: HMAC-SHA256 {api_key}:{base64(hmac_sha256(api_secret, "{ts}\n{METHOD}\n{path}\n{query}\n{body_hash}"))}`
 */
export async function signRequest(input: SignRequestInput): Promise<SignedRequestResult> {
  if (
    typeof input.apiKey !== "string" ||
    input.apiKey.length === 0 ||
    INVALID_API_KEY_RE.test(input.apiKey)
  ) {
    throw new TypeError(
      "apiKey must be a non-empty string without whitespace, control characters, or ':'.",
    );
  }
  if (
    typeof input.apiSecret !== "string" ||
    input.apiSecret.trim() === "" ||
    CONTROL_CHARS_RE.test(input.apiSecret)
  ) {
    throw new TypeError("apiSecret must be a non-empty string without control characters.");
  }
  if (
    typeof input.method !== "string" ||
    input.method.length === 0 ||
    CONTROL_CHARS_RE.test(input.method) ||
    !/^[A-Za-z]+$/.test(input.method)
  ) {
    throw new TypeError(
      "HTTP method must be a non-empty ASCII token without whitespace or control characters.",
    );
  }
  if (
    typeof input.path !== "string" ||
    !input.path.startsWith("/") ||
    CONTROL_CHARS_RE.test(input.path) ||
    /[?#\\\s]/.test(input.path) ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(input.path) ||
    ENCODED_TRAVERSAL_RE.test(input.path)
  ) {
    throw new TypeError(
      "Request path must start with '/' and must not contain traversal segments, backslashes, '?', '#', whitespace, or control characters.",
    );
  }

  const timestamp = normalizeTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const query = normalizeQueryForSigning(input.query);
  const bodyHash = await computeBodyHash(input.body);
  const stringToSign = `${timestamp}\n${upperMethod}\n${input.path}\n${query}\n${bodyHash}`;
  const digest = await hmacSha256Bytes(input.apiSecret, toBytes(stringToSign));
  const signature = bytesToBase64(digest);
  const authorization = `HMAC-SHA256 ${input.apiKey}:${signature}`;

  return {
    timestamp,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  };
}

/**
 * Parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-hex}[,v1={64-hex}]`).
 * Fails closed on empty/oversized headers, spaces around `=`, malformed segments,
 * duplicate/leading-zero/non-integer `t=`, non-64-hex `v1=` entries, or missing `v1=`.
 */
export function parseWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedWebhookHeader | null {
  if (
    typeof header !== "string" ||
    header.trim() === "" ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH ||
    CONTROL_CHARS_RE.test(header)
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    const trimmedPart = rawPart.trim();
    if (trimmedPart === "") {
      return null;
    }
    const separator = trimmedPart.indexOf("=");
    if (separator < 1) {
      return null;
    }
    // Reject spaces around '=' by NOT trimming key/value individually.
    const key = trimmedPart.slice(0, separator);
    const value = trimmedPart.slice(separator + 1);
    if (
      key === "" ||
      value === "" ||
      !SAFE_HEADER_KEY_RE.test(key) ||
      /\s/.test(value)
    ) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (
        timestampCount > 1 ||
        !/^\d+$/.test(value) ||
        LEADING_ZERO_DIGITS_RE.test(value)
      ) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (!Number.isSafeInteger(parsedTimestamp) || parsedTimestamp < 0) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === "v1") {
      if (!HEX_64_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Computes a lowercase hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
 */
export async function signWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): Promise<string> {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new TypeError("Webhook timestamp must be a non-negative integer Unix timestamp.");
  }
  if (!isStringOrBytes(rawBody)) {
    throw new TypeError("Webhook rawBody must be a string or Uint8Array.");
  }

  const payload = concatBytes(toBytes(`${timestamp}.`), toBytes(rawBody));
  const digest = await hmacSha256Bytes(secret, payload);
  return bytesToHex(digest);
}

/**
 * Signs a webhook payload and returns both the hex signature(s) and the formatted
 * `X-Webhook-Signature` header (`t={timestamp},v1={hex}[,v1={secondaryHex}]`).
 */
export async function signWebhook(input: SignWebhookInput): Promise<SignedWebhookResult> {
  const signature = await signWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${signature}`];
  let secondarySignature: string | undefined;

  if (input.secondarySecret !== undefined && input.secondarySecret.trim() !== "") {
    secondarySignature = await signWebhookPayload(
      input.secondarySecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${secondarySignature}`);
  }

  return secondarySignature !== undefined
    ? {
        timestamp: input.timestamp,
        signature,
        secondarySignature,
        header: parts.join(","),
      }
    : {
        timestamp: input.timestamp,
        signature,
        header: parts.join(","),
      };
}

/**
 * Convenience helper returning just the formatted `X-Webhook-Signature` header string.
 */
export async function buildWebhookSignatureHeader(input: SignWebhookInput): Promise<string> {
  const signed = await signWebhook(input);
  return signed.header;
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={hex}`) fail-closed using Web Crypto API.
 * Supports dual-`v1=` rotation, constant-time byte comparison, and a bounded replay window (`0..86400`, default `300s`).
 */
export async function verifyWebhookSignature(
  input: VerifyWebhookSignatureInput,
): Promise<WebhookVerificationResult> {
  if (typeof input.secret !== "string" || input.secret.trim() === "") {
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
    };
  }

  if (!isStringOrBytes(input.rawBody)) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a non-negative integer.",
    };
  }

  const parsed = parseWebhookSignatureHeader(input.signatureHeader);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const payload = concatBytes(toBytes(`${parsed.timestamp}.`), toBytes(input.rawBody));
  const expectedBytes = await hmacSha256Bytes(input.secret, payload);

  let matchedIndex = -1;
  let matchedSignature = "";

  // Always compare every candidate signature in constant time to avoid index timing leaks.
  for (let index = 0; index < parsed.signatures.length; index += 1) {
    const candidateHex = parsed.signatures[index]!;
    if (candidateHex.length !== 64) {
      continue;
    }
    const candidateBytes = hexToBytes(candidateHex);
    if (candidateBytes !== null && constantTimeEqual(candidateBytes, expectedBytes)) {
      if (matchedIndex === -1) {
        matchedIndex = index;
        matchedSignature = candidateHex.toLowerCase();
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

export interface VerifyWebhookSignatureWithMatchedSecretInput {
  secret: string | readonly string[] | undefined | null;
  secondarySecret?: string | undefined | null;
  signatureHeader: string | undefined | null;
  rawBody: string | Uint8Array;
  nowSeconds?: number;
  toleranceSeconds?: number;
}

export type WebhookVerificationWithMatchedSecretResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedSignature: string;
      readonly matchedIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
      readonly matchedSecret: string;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly skewSeconds?: number;
    };

/**
 * Infers the expected `data.is_test` boolean from an explicit Paymos webhook secret prefix:
 * - `whsec_live_*` -> `false` (Production)
 * - `whsec_test_*` -> `true` (Sandbox)
 * - generic unprefixed `whsec_*` -> `null`
 */
export function inferExpectedIsTestFromWebhookSecret(secret: string | undefined | null): boolean | null {
  if (typeof secret !== "string") {
    return null;
  }
  const trimmed = secret.trim();
  if (trimmed.startsWith("whsec_live_")) {
    return false;
  }
  if (trimmed.startsWith("whsec_test_")) {
    return true;
  }
  return null;
}

function collectCandidateWebhookSecrets(
  secret: string | readonly string[] | undefined | null,
  secondarySecret?: string | undefined | null,
): string[] | null {
  const unique: string[] = [];
  const seen = new Set<string>();

  const add = (value: unknown): boolean => {
    if (typeof value !== "string" || value.trim() === "") {
      return false;
    }
    if (!seen.has(value)) {
      seen.add(value);
      unique.push(value);
    }
    return true;
  };

  if (typeof secret === "string") {
    if (!add(secret)) return null;
  } else if (Array.isArray(secret)) {
    if (secret.length === 0) return null;
    for (const item of secret) {
      if (!add(item)) return null;
    }
  } else {
    return null;
  }

  if (secondarySecret !== undefined && secondarySecret !== null && secondarySecret !== "") {
    if (!add(secondarySecret)) return null;
  }

  return unique.length > 0 ? unique : null;
}

/**
 * Constant-time webhook signature verifier supporting single or rotated secrets and returning
 * the exact `matchedSecret` on success without altering `verifyWebhookSignature`'s return shape.
 */
export async function verifyWebhookSignatureWithMatchedSecret(
  input: VerifyWebhookSignatureWithMatchedSecretInput,
): Promise<WebhookVerificationWithMatchedSecretResult> {
  const candidateSecrets = collectCandidateWebhookSecrets(input.secret, input.secondarySecret);
  if (!candidateSecrets) {
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
    };
  }

  if (!isStringOrBytes(input.rawBody)) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a non-negative integer.",
    };
  }

  const parsed = parseWebhookSignatureHeader(input.signatureHeader);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const payload = concatBytes(toBytes(`${parsed.timestamp}.`), toBytes(input.rawBody));
  const candidateBuffers = parsed.signatures.map((hex) =>
    hex.length === 64 ? hexToBytes(hex) : null,
  );

  let matchedIndex = -1;
  let matchedSignature = "";
  let matchedSecret = "";

  // Evaluate every (secret, signature) pair in constant time without early exit.
  for (const secret of candidateSecrets) {
    const expectedBytes = await hmacSha256Bytes(secret, payload);
    for (let index = 0; index < parsed.signatures.length; index += 1) {
      const candidateBytes = candidateBuffers[index];
      if (candidateBytes !== null && candidateBytes !== undefined && constantTimeEqual(candidateBytes, expectedBytes)) {
        if (matchedIndex === -1) {
          matchedIndex = index;
          matchedSignature = parsed.signatures[index]!.toLowerCase();
          matchedSecret = secret;
        }
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
      matchedSecret,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

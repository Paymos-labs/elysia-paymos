import { Elysia } from "elysia";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { WebhookVerificationFailureReason } from "../src/crypto.js";

const mockVerifyWebhookSignature = vi.fn();

vi.mock("../src/crypto.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/crypto.js")>();
  return {
    ...actual,
    verifyWebhookSignature: (...args: unknown[]) => mockVerifyWebhookSignature(...args),
    verifyWebhookSignatureWithMatchedSecret: (...args: unknown[]) =>
      mockVerifyWebhookSignature(...args),
  };
});

import { PAYMOS_WEBHOOK_SIGNATURE_HEADER } from "../src/crypto.js";
import { paymosWebhook } from "../src/webhook-plugin.js";

const WEBHOOK_SECRET = "whsec_test_secret";
const NOW = 1700000000;
const VALID_HEADER =
  "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
const VALID_RAW_BODY =
  '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123","is_test":true}}';

describe("RFC 9457 ProblemDetails verification masking and zero message leakage", () => {
  afterEach(() => {
    mockVerifyWebhookSignature.mockReset();
  });

  it("masks all internal verification failure reasons, never leaks verification.message or thrown errors, and preserves RFC 9457 ProblemDetails", async () => {
    const cases: Array<{
      label: string;
      setup: (canary: string) => void;
      expectedCode: string;
      expectedDetail: string;
      forbiddenSubstrings?: readonly string[];
    }> = [
      {
        label: "empty_secret (masked)",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "empty_secret",
            message: canary,
          }),
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["empty_secret"],
      },
      {
        label: "missing_secret runtime reason (masked)",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "missing_secret" as WebhookVerificationFailureReason,
            message: canary,
          }),
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["missing_secret"],
      },
      {
        label: "invalid_tolerance (masked)",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "invalid_tolerance",
            message: canary,
          }),
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["invalid_tolerance"],
      },
      {
        label: "invalid_timestamp (masked)",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "invalid_timestamp",
            message: canary,
          }),
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["invalid_timestamp"],
      },
      {
        label: "invalid_body (masked)",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "invalid_body",
            message: canary,
          }),
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["invalid_body"],
      },
      {
        label: "signature_mismatch",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "signature_mismatch",
            message: canary,
          }),
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["signature_mismatch"],
      },
      {
        label: "malformed_header",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "malformed_header",
            message: canary,
          }),
        expectedCode: "malformed_header",
        expectedDetail: "Malformed webhook signature header.",
      },
      {
        label: "timestamp_skew",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "timestamp_skew",
            message: canary,
          }),
        expectedCode: "timestamp_skew",
        expectedDetail: "Webhook timestamp is outside the allowed replay window.",
      },
      {
        label: "unexpected runtime failure reason (masked)",
        setup: (canary) =>
          mockVerifyWebhookSignature.mockResolvedValueOnce({
            valid: false,
            reason: "internal_secret_runtime_reason" as WebhookVerificationFailureReason,
            message: canary,
          }),
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["internal_secret_runtime_reason"],
      },
      {
        label: "verifyWebhookSignature throws unexpected Error",
        setup: (canary) => mockVerifyWebhookSignature.mockRejectedValueOnce(new Error(canary)),
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
      },
    ];

    const onEvent = vi.fn();
    const defaultApp = new Elysia().use(
      paymosWebhook({
        webhookSecret: WEBHOOK_SECRET,
        nowSeconds: NOW,
        onEvent,
      }),
    );

    const throwingOnErrorApp = new Elysia().use(
      paymosWebhook({
        webhookSecret: WEBHOOK_SECRET,
        nowSeconds: NOW,
        onEvent,
        onError: () => {
          throw new Error("CUSTOM_ONERROR_INTERNAL_LEAK_CANARY");
        },
      }),
    );

    for (const [mode, app] of [
      ["default", defaultApp],
      ["onError-throws-fallback", throwingOnErrorApp],
    ] as const) {
      for (let i = 0; i < cases.length; i += 1) {
        const testCase = cases[i]!;
        const canary = `SENSITIVE_VERIFY_CANARY_${mode}_${i}_whsec_live_secret`;
        testCase.setup(canary);

        const res = await app.handle(
          new Request("http://localhost/webhooks/paymos", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VALID_HEADER,
            },
            body: VALID_RAW_BODY,
          }),
        );

        const ctxLabel = `${mode}: ${testCase.label}`;
        expect(res.status, ctxLabel).toBe(401);
        expect(res.headers.get("content-type"), ctxLabel).toBe(
          "application/problem+json; charset=utf-8",
        );
        expect(res.headers.get("x-content-type-options"), ctxLabel).toBe("nosniff");
        expect(res.headers.get("cache-control"), ctxLabel).toBe("no-store");

        const rawText = await res.text();
        expect(rawText, ctxLabel).not.toContain(canary);
        expect(rawText, ctxLabel).not.toContain(WEBHOOK_SECRET);
        expect(rawText, ctxLabel).not.toContain("CUSTOM_ONERROR_INTERNAL_LEAK_CANARY");
        for (const forbidden of testCase.forbiddenSubstrings ?? []) {
          expect(rawText, `${ctxLabel} forbidden=${forbidden}`).not.toContain(forbidden);
        }

        const body = JSON.parse(rawText) as Record<string, unknown>;
        expect("error" in body, ctxLabel).toBe(false);
        expect(body, ctxLabel).toEqual({
          type: `https://paymos.io/docs/errors/codes#${testCase.expectedCode}`,
          title: "Unauthorized",
          status: 401,
          detail: testCase.expectedDetail,
          code: testCase.expectedCode,
        });
      }
    }

    expect(onEvent).not.toHaveBeenCalled();
  });

  it("passes internal error context cleanly to custom onError when onError succeeds", async () => {
    mockVerifyWebhookSignature.mockResolvedValueOnce({
      valid: false,
      reason: "invalid_tolerance",
      message: "SHOULD_NOT_PROPAGATE_TO_ONERROR_MESSAGE",
    });

    const observedErrors: Array<{ status: number; code: string; message: string; reason?: string }> =
      [];

    const app = new Elysia().use(
      paymosWebhook({
        webhookSecret: WEBHOOK_SECRET,
        nowSeconds: NOW,
        onEvent: () => undefined,
        onError: (err) => {
          observedErrors.push({
            status: err.status,
            code: err.code,
            message: err.message,
            reason: err.reason,
          });
          return new Response(JSON.stringify({ handled: true }), {
            status: err.status,
            headers: { "content-type": "application/json" },
          });
        },
      }),
    );

    const res = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VALID_HEADER,
        },
        body: VALID_RAW_BODY,
      }),
    );

    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ handled: true });
    expect(observedErrors).toEqual([
      {
        status: 401,
        code: "invalid_tolerance",
        reason: "invalid_tolerance",
        message: "Webhook signature verification failed.",
      },
    ]);
  });
});

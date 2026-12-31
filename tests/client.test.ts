import { inspect } from "node:util";
import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_MAX_RETRY_DELAY_MS,
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_USER_AGENT,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  isValidBaseUrl,
  normalizeBaseUrl,
  parseRetryAfterMs,
  redactSecrets,
} from "../src/index.js";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

describe("Paymos product truth constants", () => {
  it("keeps 4 stablecoins separate from gold-backed XAUT and separates 13 deposit vs 11 withdrawal networks", () => {
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_ACCEPTED_ASSETS).toEqual(["USDT", "USDC", "USD1", "DAI", "XAUT"]);
    expect((PAYMOS_STABLECOINS as readonly string[]).includes("XAUT")).toBe(false);

    expect(PAYMOS_DEPOSIT_NETWORKS).toEqual([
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
    ]);
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);

    expect(PAYMOS_WITHDRAWAL_NETWORKS).toEqual([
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
    ]);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect((PAYMOS_WITHDRAWAL_NETWORKS as readonly string[]).includes("NEAR")).toBe(false);
    expect((PAYMOS_WITHDRAWAL_NETWORKS as readonly string[]).includes("SUI")).toBe(false);
    expect(PAYMOS_API_BASE_URL).toBe("https://api.paymos.io");
    expect(PAYMOS_USER_AGENT).toMatch(/^paymos-elysia\/\d+\.\d+\.\d+$/);
  });
});

describe("PaymosClient SSRF baseUrl validation", () => {
  it("accepts ASCII public HTTPS root URLs and blocks insecure, non-ASCII, and internal URLs", () => {
    expect(isValidBaseUrl("https://api.paymos.io")).toBe(true);
    expect(isValidBaseUrl("https://api.paymos.io/")).toBe(true);
    expect(normalizeBaseUrl("https://api.paymos.io/")).toBe("https://api.paymos.io");
    expect(isValidBaseUrl("https://sandbox.example.com:8443")).toBe(true);
    expect(isValidBaseUrl("https://[2606:4700:4700::1111]")).toBe(true);
    expect(isValidBaseUrl("https://1.1.1.1")).toBe(true);

    const blocked = [
      "",
      "http://api.paymos.io",
      "http://localhost:8787",
      "http://127.0.0.1:8787",
      "http://[::1]:8787",
      "https://localhost",
      "https://api.localhost",
      "https://service.internal",
      "https://printer.local",
      "https://metadata",
      "https://127.0.0.1",
      "https://10.0.0.1",
      "https://172.16.0.1",
      "https://192.168.1.1",
      "https://169.254.169.254",
      "https://100.64.0.1",
      "https://0x7f000001",
      "https://2130706433",
      "https://[::1]",
      "https://[::ffff:127.0.0.1]",
      "https://[fc00::1]",
      "https://[fe80::1]",
      "https://[fe80::1%25eth0]",
      "https://[2001:db8::1]",
      "https://user:pass@api.paymos.io",
      "https://api.paymos.io/v1",
      "https://api.paymos.io?x=1",
      "https://api.paymos.io#frag",
      "https://api.paymos.io.",
      "https://api.paymos.io:0",
      "https://api.paymos.io:0443",
      // Non-ASCII / Unicode full-width dot
      "https://api\u3002paymos.io",
      "https://p\u0430ymos.io",
    ];

    for (const candidate of blocked) {
      expect(isValidBaseUrl(candidate), `Expected blocked: ${candidate}`).toBe(false);
    }
  });

  it("allows loopback http:// ONLY when allowInsecureHttp: true, still blocking non-loopback http://", () => {
    expect(isValidBaseUrl("http://localhost:8787", { allowInsecureHttp: true })).toBe(true);
    expect(isValidBaseUrl("http://127.0.0.1:8787", { allowInsecureHttp: true })).toBe(true);
    expect(isValidBaseUrl("http://[::1]:8787", { allowInsecureHttp: true })).toBe(true);

    expect(isValidBaseUrl("http://api.paymos.io", { allowInsecureHttp: true })).toBe(false);
    expect(isValidBaseUrl("http://169.254.169.254", { allowInsecureHttp: true })).toBe(false);
    expect(isValidBaseUrl("http://10.0.0.1:8080", { allowInsecureHttp: true })).toBe(false);
    expect(isValidBaseUrl("http://localhost:8787/v1", { allowInsecureHttp: true })).toBe(false);
    expect(isValidBaseUrl("http://user:pass@localhost:8787", { allowInsecureHttp: true })).toBe(
      false,
    );

    const localClient = new PaymosClient({
      apiKey: "pk_test_local",
      apiSecret: "sk_test_local",
      baseUrl: "http://127.0.0.1:8787",
      allowInsecureHttp: true,
    });
    expect(localClient.baseUrl).toBe("http://127.0.0.1:8787");

    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_test_local",
          apiSecret: "sk_test_local",
          baseUrl: "http://127.0.0.1:8787",
        }),
    ).toThrow(PaymosConfigurationError);
  });
});

describe("PaymosClient Payment, Payout, Sandbox Simulator, and System operations", () => {
  it("handles Payment (pk_*) invoice, payment channel, deposit, refund, and sandbox simulator flows", async () => {
    const calls: Array<{
      url: string;
      method: string;
      headers: Headers;
      body: string | undefined;
      redirect: RequestRedirect | undefined;
    }> = [];

    const mockFetch: typeof globalThis.fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      const body = typeof init?.body === "string" ? init.body : undefined;
      calls.push({ url, method, headers, body, redirect: init?.redirect });

      if (method === "POST" && url.endsWith("/v1/invoices")) {
        return jsonResponse(
          {
            invoice_id: "inv_prod_1",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_prod_1",
            order: { external_id: "order-1", amount: "47.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          },
          201,
        );
      }
      if (method === "GET" && url.includes("/v1/invoices?")) {
        return jsonResponse({ items: [], next_cursor: null });
      }
      if (method === "GET" && url.endsWith("/v1/invoices/inv_prod_1")) {
        return jsonResponse({ invoice_id: "inv_prod_1", status: "paid" });
      }
      if (method === "POST" && url.endsWith("/v1/invoices/inv_prod_1/cancel")) {
        return jsonResponse({ invoice_id: "inv_prod_1", status: "cancelled" });
      }
      if (method === "POST" && url.endsWith("/v1/invoices/inv_prod_1/confirm-payment")) {
        return jsonResponse({ invoice_id: "inv_prod_1", status: "awaiting_payment" });
      }
      if (method === "POST" && url.endsWith("/v1/sandbox/invoices/inv_prod_1/simulate-payment")) {
        return jsonResponse({ invoice_id: "inv_prod_1", status: "paid" });
      }
      if (method === "POST" && url.endsWith("/v1/payment-channels")) {
        return jsonResponse(
          { id: "pch_1", project_id: "prj_1", external_id: "cust_1", status: "active" },
          201,
        );
      }
      if (method === "GET" && url.endsWith("/v1/payment-channels/pch_1")) {
        return jsonResponse({ id: "pch_1", status: "active" });
      }
      if (method === "GET" && url.includes("/v1/payment-channels?")) {
        return jsonResponse({ items: [{ id: "pch_1" }], next_cursor: null });
      }
      if (method === "POST" && url.endsWith("/v1/payment-channels/pch_1/block")) {
        return jsonResponse({ id: "pch_1", status: "blocked" });
      }
      if (method === "POST" && url.endsWith("/v1/payment-channels/pch_1/unblock")) {
        return jsonResponse({ id: "pch_1", status: "active" });
      }
      if (
        method === "POST" &&
        url.endsWith("/v1/sandbox/payment-channels/pch_1/simulate-deposit")
      ) {
        return jsonResponse({ id: "pcd_sim_1", status: "confirmed" }, 201);
      }
      if (method === "GET" && url.includes("/v1/payment-channel-deposits?")) {
        return jsonResponse({ items: [{ id: "pcd_1" }], next_cursor: "cur_2" });
      }
      if (method === "POST" && url.endsWith("/v1/refunds")) {
        return jsonResponse(
          {
            withdrawal_id: "wdr_ref_1",
            invoice_id: "inv_prod_1",
            type: "refund",
            mode: "full",
            status: "created",
          },
          201,
        );
      }
      if (method === "POST" && url.endsWith("/v1/sandbox/refunds/wdr_ref_1/simulate")) {
        return jsonResponse({ withdrawal_id: "wdr_ref_1", status: "completed" });
      }
      return jsonResponse({ server_time: 1700000000 });
    });

    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: mockFetch,
      clock: () => 1700000000 * 1000,
    });

    // Fiat invoice omits `network` and omits null product description
    const inv = await client.createInvoice({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      network: "TRC20",
      external_order_id: "order-1",
      products: [{ title: "Studio Pro", description: null, quantity: 2, unit_amount: "24.50" }],
    });
    expect(inv.invoice_id).toBe("inv_prod_1");
    const createBody = JSON.parse(calls[0]!.body!) as Record<string, unknown>;
    expect(createBody.network).toBeUndefined();
    expect(createBody.products).toEqual([
      { title: "Studio Pro", quantity: 2, unit_amount: "24.50" },
    ]);
    expect(calls[0]!.headers.get("user-agent")).toBe(PAYMOS_USER_AGENT);
    expect(calls[0]!.headers.get("authorization")).toMatch(/^HMAC-SHA256 pk_test_key:/);
    expect(calls[0]!.redirect).toBe("error");

    // Non-string optional fields rejected cleanly with TypeError
    expect(() =>
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USDT",
        network: 123 as never,
        external_order_id: "order-bad-net",
      }),
    ).toThrow(TypeError);
    expect(() =>
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        client_id: 999 as never,
        external_order_id: "order-bad-client",
      }),
    ).toThrow(TypeError);
    expect(() =>
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "order-bad-desc",
        products: [{ title: "X", description: 42 as never, quantity: 1, unit_amount: "10.00" }],
      }),
    ).toThrow(TypeError);

    // Crypto invoice (XAUT) keeps `network`
    await client.createInvoice({
      project_id: "prj_1",
      amount: "0.25",
      currency: "XAUT",
      network: "ERC20",
      external_order_id: "order-xaut",
      products: null,
    });
    const xautBody = JSON.parse(calls[1]!.body!) as Record<string, unknown>;
    expect(xautBody.network).toBe("ERC20");
    expect(xautBody.products).toBeNull();

    await client.listInvoices({ project_id: "prj/a", limit: 50, status: ["paid_over", "paid"] });
    expect(calls[2]!.url).toBe(
      "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
    );
    expect(calls[2]!.headers.get("authorization")).toBe(
      "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
    );

    await client.getInvoice("inv_prod_1");
    await client.cancelInvoice("inv_prod_1", "Customer cancelled");

    // Host-to-Host confirmInvoicePayment & sandbox simulateInvoicePayment
    const confirmed = await client.confirmInvoicePayment("inv_prod_1", {
      currency: "usdt",
      network: "trc20",
    });
    expect(confirmed.status).toBe("awaiting_payment");
    const confirmCall = calls.find((c) => c.url.endsWith("/confirm-payment"))!;
    expect(JSON.parse(confirmCall.body!)).toEqual({ currency: "USDT", network: "TRC20" });

    const simInv = await client.simulateInvoicePayment("inv_prod_1", "paid");
    expect(simInv.status).toBe("paid");
    expect(() => client.simulateInvoicePayment("inv_prod_1", "bogus" as never)).toThrow(TypeError);

    await client.createPaymentChannel({ project_id: "prj_1", external_id: "cust_1" });
    await client.getPaymentChannel("pch_1");
    await client.listPaymentChannels({ project_id: "prj_1", status: ["active"] });

    // block/unblock are body-less POST requests (no body, no Content-Type header)
    const blocked = await client.blockPaymentChannel("pch_1");
    expect(blocked.status).toBe("blocked");
    const blockCall = calls.find((c) => c.url.endsWith("/block"))!;
    expect(blockCall.body).toBeUndefined();
    expect(blockCall.headers.get("content-type")).toBeNull();

    const unblocked = await client.unblockPaymentChannel("pch_1");
    expect(unblocked.status).toBe("active");

    const simDep = await client.simulatePaymentChannelDeposit("pch_1", {
      amount: "10.50",
      currency: "usdt",
      network: "ton",
      stage: "confirmed",
    });
    expect(simDep.id).toBe("pcd_sim_1");
    const simDepCall = calls.find((c) => c.url.endsWith("/simulate-deposit"))!;
    expect(JSON.parse(simDepCall.body!)).toEqual({
      amount: "10.50",
      currency: "USDT",
      network: "TON",
      stage: "confirmed",
    });
    expect(() =>
      client.simulatePaymentChannelDeposit("pch_1", {
        amount: "10.50",
        currency: "USDT",
        network: "TON",
        stage: "invalid" as never,
      }),
    ).toThrow(TypeError);

    const deposits = await client.listPaymentChannelDeposits({
      payment_channel_id: "pch_1",
      limit: 25,
    });
    expect(deposits.next_cursor).toBe("cur_2");

    const refund = await client.createRefund({
      invoice_id: "inv_prod_1",
      mode: "full",
      external_order_id: "refund-order-1",
    });
    expect(refund.withdrawal_id).toBe("wdr_ref_1");

    const simRef = await client.simulateRefund("wdr_ref_1", "completed");
    expect(simRef.status).toBe("completed");
    expect(() => client.simulateRefund("wdr_ref_1", "pending" as never)).toThrow(TypeError);

    // Forbidden refund fields rejected client-side
    expect(() =>
      client.createRefund({
        invoice_id: "inv_prod_1",
        mode: "full",
        external_order_id: "refund-order-2",
        amount: "10.00",
      } as never),
    ).toThrow(TypeError);

    // GET /v1/time is UNAUTHENTICATED (no Authorization, no X-Request-Timestamp)
    const timeRes = await client.getTime();
    expect(timeRes.server_time).toBe(1700000000);
    const timeCall = calls[calls.length - 1]!;
    expect(timeCall.url).toBe("https://api.paymos.io/v1/time");
    expect(timeCall.headers.get("authorization")).toBeNull();
    expect(timeCall.headers.get("x-request-timestamp")).toBeNull();
  });

  it("enforces Payment (pk_*) vs Payout (rk_*) isolation, environment matching, and case-insensitive prefixes", async () => {
    const authHeaders: Array<{ path: string; auth: string | null; body: string | undefined }> = [];
    const mockFetch: typeof globalThis.fetch = vi.fn(async (input, init) => {
      const url = new URL(String(input));
      authHeaders.push({
        path: url.pathname,
        auth: new Headers(init?.headers).get("authorization"),
        body: typeof init?.body === "string" ? init.body : undefined,
      });
      if (url.pathname === "/v1/balances") {
        return jsonResponse([{ currency: "USDT", available: "120.50" }]);
      }
      if (url.pathname === "/v1/withdrawals" && init?.method === "POST") {
        return jsonResponse({ withdrawal_id: "wdr_1", status: "created" }, 201);
      }
      if (url.pathname === "/v1/withdrawals/wdr_1") {
        return jsonResponse({ withdrawal_id: "wdr_1", status: "completed" });
      }
      if (url.pathname === "/v1/withdrawals" && init?.method === "GET") {
        return jsonResponse({ items: [], next_cursor: null });
      }
      if (url.pathname === "/v1/withdrawals/wdr_1/cancel") {
        return jsonResponse({ withdrawal_id: "wdr_1", status: "cancelled" });
      }
      if (url.pathname === "/v1/sandbox/withdrawals/wdr_1/simulate-completion") {
        return jsonResponse({ withdrawal_id: "wdr_1", status: "completed" });
      }
      return jsonResponse({ invoice_id: "inv_1" });
    });

    // Payment-only client rejects Payout methods (including simulateWithdrawalCompletion)
    const paymentOnly = new PaymosClient({
      apiKey: "pk_test_only",
      apiSecret: "sk_test_only",
      fetch: mockFetch,
    });
    expect(paymentOnly.hasPaymentCredentials).toBe(true);
    expect(paymentOnly.hasPayoutCredentials).toBe(false);
    await expect(paymentOnly.getBalances()).rejects.toThrow(PaymosConfigurationError);
    await expect(paymentOnly.simulateWithdrawalCompletion("wdr_1")).rejects.toThrow(
      PaymosConfigurationError,
    );

    // Payout-only client (including uppercase prefix RK_TEST_) rejects Payment methods
    const payoutOnly = new PaymosClient({
      apiKey: "RK_TEST_only",
      apiSecret: "sk_test_payout",
      fetch: mockFetch,
    });
    expect(payoutOnly.hasPaymentCredentials).toBe(false);
    expect(payoutOnly.hasPayoutCredentials).toBe(true);
    await expect(payoutOnly.getInvoice("inv_1")).rejects.toThrow(PaymosConfigurationError);
    await expect(payoutOnly.confirmInvoicePayment("inv_1", { currency: "USDT", network: "TRC20" })).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(payoutOnly.simulateInvoicePayment("inv_1", "paid")).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(payoutOnly.simulateRefund("wdr_1", "completed")).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(
      payoutOnly.simulatePaymentChannelDeposit("pch_1", {
        amount: "10.00",
        currency: "USDT",
        network: "TON",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    // Mixed test/live environments rejected eagerly
    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_test_pay",
          apiSecret: "sk_test_pay",
          payoutApiKey: "rk_live_payout",
          payoutApiSecret: "sk_live_payout",
        }),
    ).toThrow(PaymosConfigurationError);
    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_live_pay",
          apiSecret: "sk_live_pay",
          payoutApiKey: "rk_test_payout",
          payoutApiSecret: "sk_test_payout",
        }),
    ).toThrow(PaymosConfigurationError);

    // Dual client signs Payment endpoints with pk_* and Payout endpoints with rk_*
    const dual = new PaymosClient({
      apiKey: "pk_test_pay",
      apiSecret: "sk_test_pay",
      payoutApiKey: "rk_test_payout",
      payoutApiSecret: "sk_test_payout",
      fetch: mockFetch,
      clock: () => 1700000000 * 1000,
    });

    await dual.getInvoice("inv_1");
    const balances = await dual.getBalances();
    expect(balances).toEqual([{ currency: "USDT", available: "120.50" }]);
    await dual.createWithdrawal({
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRC20",
      currency: "USDT",
      amount: "25.00",
      external_order_id: "payout-1",
    });
    await dual.getWithdrawal("wdr_1");
    await dual.listWithdrawals({ status: ["completed"], limit: 10 });
    await dual.cancelWithdrawal("wdr_1", "Duplicate payout");
    const simWdr = await dual.simulateWithdrawalCompletion("wdr_1");
    expect(simWdr.status).toBe("completed");

    // Withdrawal external_order_id > 200 rejected
    expect(() =>
      dual.createWithdrawal({
        destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        network: "TRC20",
        currency: "USDT",
        amount: "25.00",
        external_order_id: "x".repeat(201),
      }),
    ).toThrow(TypeError);

    expect(authHeaders[0]!.auth).toMatch(/^HMAC-SHA256 pk_test_pay:/);
    for (const entry of authHeaders.slice(1)) {
      expect(entry.auth).toMatch(/^HMAC-SHA256 rk_test_payout:/);
    }
    const simWdrCall = authHeaders.find((c) => c.path.endsWith("/simulate-completion"))!;
    expect(simWdrCall.body).toBeUndefined();

    // Reject PK_* (case-insensitive) passed as payoutApiKey
    expect(
      () =>
        new PaymosClient({
          payoutApiKey: "PK_test_wrong",
          payoutApiSecret: "sk_test_wrong",
        }),
    ).toThrow(PaymosConfigurationError);
  });
});

describe("PaymosClient security hardening (redirects, path traversal, bounded response, timeout, capped retries, redaction)", () => {
  it("passes redirect: 'error' and fails closed if a fetch implementation returns 3xx", async () => {
    let seenRedirect: RequestRedirect | undefined;
    const redirectFetch: typeof globalThis.fetch = vi.fn(async (_input, init) => {
      seenRedirect = init?.redirect;
      return new Response(null, {
        status: 302,
        headers: { location: "https://evil.example.com/steal" },
      });
    });

    const client = new PaymosClient({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      retry: false,
      fetch: redirectFetch,
    });

    await expect(client.getInvoice("inv_1")).rejects.toThrow(/redirects are disabled/i);
    expect(seenRedirect).toBe("error");
    expect(redirectFetch).toHaveBeenCalledTimes(1);
  });

  it("blocks path traversal, slashes, query, hash, CRLF, and encoded traversal in IDs and raw paths", async () => {
    const mockFetch = vi.fn();
    const client = new PaymosClient({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      payoutApiKey: "rk_test_1",
      payoutApiSecret: "sk_test_2",
      fetch: mockFetch,
    });

    const maliciousIds = [
      "",
      "   ",
      ".",
      "..",
      "../balances",
      "inv_1/cancel",
      "inv_1\\cancel",
      "inv_1?foo=bar",
      "inv_1#frag",
      "inv_1\r\nX-Injected: yes",
      "inv_1%2f..%2fbalances",
      "inv_1%2e%2e",
      "inv_1%0d%0a",
    ];

    for (const badId of maliciousIds) {
      expect(() => client.getInvoice(badId), `getInvoice(${JSON.stringify(badId)})`).toThrow(
        TypeError,
      );
      expect(() => client.getPaymentChannel(badId)).toThrow(TypeError);
      expect(() => client.blockPaymentChannel(badId)).toThrow(TypeError);
      expect(() => client.getWithdrawal(badId)).toThrow(TypeError);
    }

    await expect(client.request("GET", "/v1/invoices/../balances")).rejects.toThrow(TypeError);
    await expect(client.request("GET", "/v1/invoices?x=1")).rejects.toThrow(TypeError);
    await expect(client.request("GET", "/v1/invoices\r\nEvil: 1")).rejects.toThrow(TypeError);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("enforces maxResponseBytes on both declared Content-Length and chunked streams", async () => {
    const oversizedDeclaredFetch: typeof globalThis.fetch = vi.fn(async () => {
      return new Response("x".repeat(50), {
        status: 200,
        headers: { "content-length": "9999" },
      });
    });

    const client1 = new PaymosClient({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      maxResponseBytes: 128,
      retry: false,
      fetch: oversizedDeclaredFetch,
    });
    await expect(client1.getTime()).rejects.toThrow(/maxResponseBytes/);

    const oversizedStreamFetch: typeof globalThis.fetch = vi.fn(async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array(80));
          controller.enqueue(new Uint8Array(80));
          controller.close();
        },
      });
      return new Response(stream, { status: 200 });
    });

    const client2 = new PaymosClient({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      maxResponseBytes: 128,
      retry: false,
      fetch: oversizedStreamFetch,
    });
    await expect(client2.getTime()).rejects.toThrow(/maxResponseBytes/);
  });

  it("aborts hung requests cleanly via per-attempt timeout and cleans up timers", async () => {
    const slowFetch: typeof globalThis.fetch = vi.fn((_input, init) => {
      return new Promise<Response>((_resolve, reject) => {
        const signal = init?.signal;
        if (signal?.aborted) {
          reject(signal.reason);
          return;
        }
        signal?.addEventListener("abort", () => reject(signal.reason), { once: true });
      });
    });

    const client = new PaymosClient({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      timeoutMs: 30,
      retry: false,
      fetch: slowFetch,
    });

    await expect(client.getTime()).rejects.toThrow(PaymosError);
  });

  it("caps Retry-After (99999999 -> maxRetryDelayMs, Infinity -> null/backoff) and respects retry contract", async () => {
    expect(parseRetryAfterMs("99999999")).toBe(DEFAULT_MAX_RETRY_DELAY_MS);
    expect(parseRetryAfterMs("99999999", Date.now(), 5_000)).toBe(5_000);
    expect(parseRetryAfterMs("Infinity")).toBeNull();
    expect(parseRetryAfterMs("-10")).toBeNull();
    expect(parseRetryAfterMs("NaN")).toBeNull();

    const delays: number[] = [];
    let hugeCalls = 0;
    let infCalls = 0;
    let getCalls = 0;
    let post500Calls = 0;

    const mockFetch: typeof globalThis.fetch = vi.fn(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/v1/time")) {
        getCalls += 1;
        return getCalls === 1
          ? jsonResponse({ detail: "Unavailable" }, 503)
          : jsonResponse({ server_time: 1 });
      }
      if (url.endsWith("/v1/payment-channels") && init?.body?.toString().includes("huge")) {
        hugeCalls += 1;
        return hugeCalls === 1
          ? jsonResponse({ detail: "Rate limit" }, 429, { "retry-after": "99999999" })
          : jsonResponse({ id: "pch_huge" }, 201);
      }
      if (url.endsWith("/v1/payment-channels") && init?.body?.toString().includes("inf")) {
        infCalls += 1;
        return infCalls === 1
          ? jsonResponse({ detail: "Rate limit" }, 429, { "retry-after": "Infinity" })
          : jsonResponse({ id: "pch_inf" }, 201);
      }
      if (url.endsWith("/v1/invoices") && init?.method === "POST") {
        post500Calls += 1;
        return jsonResponse({ detail: "Internal error" }, 500);
      }
      return jsonResponse({});
    });

    const client = new PaymosClient({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      retry: { maxRetries: 2, baseDelayMs: 50, maxRetryDelayMs: 10_000 },
      fetch: mockFetch,
      sleep: async (ms) => {
        delays.push(ms);
      },
    });

    expect((await client.getTime()).server_time).toBe(1);
    expect(getCalls).toBe(2);

    const chHuge = await client.createPaymentChannel({ project_id: "prj_1", external_id: "huge" });
    expect(chHuge.id).toBe("pch_huge");
    expect(delays).toContain(10_000);

    const chInf = await client.createPaymentChannel({ project_id: "prj_1", external_id: "inf" });
    expect(chInf.id).toBe("pch_inf");
    // Retry-After: Infinity falls back to finite baseDelayMs (50), never Infinity or NaN
    expect(delays[delays.length - 1]).toBe(50);

    await expect(
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "o1",
      }),
    ).rejects.toThrow(PaymosApiError);
    expect(post500Calls).toBe(1);
  });

  it("invokes fetch detached (this !== client) to avoid WebIDL Illegal invocation on Cloudflare Workers", async () => {
    let observedThis: unknown = "sentinel";
    const strictFetch = function (
      this: unknown,
      _input: string | URL | Request,
      _init?: RequestInit,
    ): Promise<Response> {
      observedThis = this;
      return Promise.resolve(jsonResponse({ server_time: 1700000000 }));
    } as typeof globalThis.fetch;

    const client = new PaymosClient({
      apiKey: "pk_test_1",
      apiSecret: "sk_test_1",
      fetch: strictFetch,
    });

    await client.getTime();
    expect(observedThis).not.toBe(client);
    expect(observedThis).toBeUndefined();
  });

  it("redacts secrets (including =, /, -, + prefixes, trailing-backslash JSON escaping, direct ProblemDetails, and error causes)", async () => {
    // Pattern redaction edge cases including =, /, -, + prefixes
    expect(redactSecrets("sk_live_abc+def/ghi==")).toBe("[REDACTED]");
    expect(redactSecrets("token whsec_abc123- here")).toBe("token [REDACTED] here");
    expect(redactSecrets("pk_test_abc+123/xyz=")).toBe("[REDACTED]");
    expect(redactSecrets("secret=sk_live_abc123")).toBe("secret=[REDACTED]");
    expect(redactSecrets("api_key=pk_live_abc123")).toBe("api_key=[REDACTED]");
    expect(redactSecrets("whsec=whsec_abc123")).toBe("whsec=[REDACTED]");
    expect(redactSecrets("https://api.paymos.io/v1/sk_live_abc123")).toBe(
      "https://api.paymos.io/v1/[REDACTED]",
    );
    expect(redactSecrets("x-pk_live_abc123")).toBe("x-[REDACTED]");
    expect(redactSecrets("a+sk_test_xyz789")).toBe("a+[REDACTED]");

    // JSON-escaped secrets containing quotes, backslashes, and trailing backslash (jsonEscaped replaced first)
    const quotedSecret = 'my"quoted\\secret99';
    const jsonContainingEscaped = JSON.stringify({ echoed: quotedSecret });
    expect(redactSecrets(jsonContainingEscaped, [quotedSecret])).toBe('{"echoed":"[REDACTED]"}');

    const trailingBackslashSecret = "abc\\";
    const jsonWithTrailingBackslash = JSON.stringify({ s: trailingBackslashSecret });
    const redactedTrailing = redactSecrets(jsonWithTrailingBackslash, [trailingBackslashSecret]);
    expect(redactedTrailing).toBe('{"s":"[REDACTED]"}');
    expect(JSON.parse(redactedTrailing)).toEqual({ s: "[REDACTED]" });

    // Direct PaymosApiError construction redacts ALL ProblemDetails fields on a clone without mutating caller input
    const originalProblem = {
      type: `https://err.example/${quotedSecret}`,
      title: `Bad ${quotedSecret}`,
      status: 400,
      detail: `Failed with sk_live_abc+def/ghi== and ${quotedSecret}`,
      code: `code_${quotedSecret}`,
      field: `field_${quotedSecret}`,
      trace_id: `trace_${quotedSecret}`,
      errors: [
        {
          code: `err_${quotedSecret}`,
          field: `f_${quotedSecret}`,
          message: "token whsec_abc123- here",
        },
      ],
    };
    const directErr = new PaymosApiError(
      400,
      `msg ${quotedSecret}`,
      originalProblem,
      new Headers({ "x-custom-secret": "topsecret" }),
      jsonContainingEscaped,
      [quotedSecret],
    );
    // Original object untouched
    expect(originalProblem.detail).toContain(quotedSecret);
    // Error fields all redacted
    expect(directErr.detail).not.toContain(quotedSecret);
    expect(directErr.detail).not.toContain("sk_live_abc+def/ghi==");
    expect(directErr.title).not.toContain(quotedSecret);
    expect(directErr.code).not.toContain(quotedSecret);
    expect(directErr.field).not.toContain(quotedSecret);
    expect(directErr.traceId).not.toContain(quotedSecret);
    expect(directErr.errors[0]!.message).toBe("token [REDACTED] here");
    expect(directErr.rawBody).not.toContain(quotedSecret);
    expect(directErr.headers.get("x-custom-secret")).toBe("[REDACTED]");

    // PaymosError sanitizes third-party cause objects & exposes safe toJSON/inspect
    const rawThirdPartyError = Object.assign(
      new Error(`socket failed for ${quotedSecret} whsec_abc123-`),
      { rawAuthHeader: `HMAC-SHA256 pk_live_secret:sig` },
    );
    const wrapped = new PaymosError("Request failed", {
      cause: rawThirdPartyError,
      secrets: [quotedSecret],
    });
    expect((wrapped.cause as Record<string, unknown>).rawAuthHeader).toBeUndefined();
    expect((wrapped.cause as Error).message).not.toContain(quotedSecret);
    expect((wrapped.cause as Error).message).not.toContain("whsec_abc123-");
    expect(JSON.stringify(wrapped)).not.toContain(quotedSecret);
    expect(inspect(wrapped)).not.toContain(quotedSecret);

    // End-to-end client API error & client inspection redaction
    const secretVal = "sk_live_superSecret+Value/999==";
    const apiKeyVal = "pk_live_keyValue123";
    const mockFetch: typeof globalThis.fetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          type: "about:blank",
          title: "Bad Request",
          status: 400,
          detail: `Validation failed for ${secretVal} and Authorization: HMAC-SHA256 ${apiKeyVal}:abc==`,
          code: "validation_failed",
          errors: [{ code: "field_required", field: "address", message: "Required." }],
        }),
        {
          status: 400,
          headers: {
            "content-type": "application/problem+json",
            authorization: `HMAC-SHA256 ${apiKeyVal}:sig`,
            "set-cookie": "session=secretcookie",
          },
        },
      );
    });

    const client = new PaymosClient({
      apiKey: apiKeyVal,
      apiSecret: secretVal,
      fetch: mockFetch,
      retry: false,
    });

    expect(JSON.stringify(client)).not.toContain(secretVal);
    expect(JSON.stringify(client)).not.toContain(apiKeyVal);
    expect(inspect(client)).not.toContain(secretVal);
    expect(inspect(client)).not.toContain(apiKeyVal);

    let caught: unknown;
    try {
      await client.getInvoice("inv_1");
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(PaymosApiError);
    const apiErr = caught as PaymosApiError;
    expect(apiErr.status).toBe(400);
    expect(apiErr.code).toBe("validation_failed");
    expect(apiErr.message).not.toContain(secretVal);
    expect(apiErr.message).not.toContain(apiKeyVal);
    expect(apiErr.rawBody).not.toContain(secretVal);
    expect(apiErr.headers.get("authorization")).toBe("[REDACTED]");
    expect(apiErr.headers.get("set-cookie")).toBe("[REDACTED]");
    expect(JSON.stringify(apiErr)).not.toContain(secretVal);
    expect(inspect(apiErr)).not.toContain(secretVal);
  });
});

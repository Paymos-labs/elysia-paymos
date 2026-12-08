import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Elysia } from "elysia";
import { describe, expect, it } from "vitest";

const currentDir = fileURLToPath(new URL(".", import.meta.url));
const distEsmEntry = resolve(currentDir, "../dist/esm/index.js");
const distCjsEntry = resolve(currentDir, "../dist/cjs/index.js");
const hasBuiltDist = existsSync(distEsmEntry) && existsSync(distCjsEntry);

describe.skipIf(!hasBuiltDist)("Dual ESM + CJS built package smoke tests", () => {
  it("loads dist/esm/index.js cleanly and runs both plugins against a real Elysia instance", async () => {
    const esm = (await import(pathToFileURL(distEsmEntry).href)) as typeof import("../src/index.js");

    expect(typeof esm.paymos).toBe("function");
    expect(typeof esm.paymosWebhook).toBe("function");
    expect(typeof esm.PaymosClient).toBe("function");
    expect(typeof esm.signRequest).toBe("function");
    expect(typeof esm.buildCanonicalQuery).toBe("function");
    expect(typeof esm.signWebhook).toBe("function");
    expect(typeof esm.verifyWebhookSignature).toBe("function");

    const rawBody =
      '  { "event_id": "evt_esm", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000000, "data": {} }  ';
    const signed = await esm.signWebhook({
      secret: "whsec_esm",
      timestamp: 1700000000,
      rawBody,
    });

    const app = new Elysia()
      .use(
        esm.paymos({
          apiKey: "pk_test_esm",
          apiSecret: "sk_test_esm",
          fetch: async () => new Response(JSON.stringify({ server_time: 1700000000 })),
        }),
      )
      .use(
        esm.paymosWebhook({
          webhookSecret: "whsec_esm",
          nowSeconds: 1700000000,
          onEvent: (event) => ({ received: true, id: event.event_id }),
        }),
      )
      .get("/time", ({ paymos }) => paymos.getTime());

    const timeRes = await app.handle(new Request("http://localhost/time"));
    expect(timeRes.status).toBe(200);
    expect(await timeRes.json()).toEqual({ server_time: 1700000000 });

    const whRes = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-webhook-signature": signed.header,
        },
        body: rawBody,
      }),
    );
    expect(whRes.status).toBe(200);
    expect(await whRes.json()).toEqual({ received: true, id: "evt_esm" });
  });

  it("loads dist/cjs/index.js cleanly via require() and matches ESM exports", async () => {
    const require = createRequire(import.meta.url);
    const cjs = require(distCjsEntry) as typeof import("../src/index.js");

    expect(typeof cjs.paymos).toBe("function");
    expect(typeof cjs.paymosWebhook).toBe("function");
    expect(typeof cjs.PaymosClient).toBe("function");
    expect(typeof cjs.signRequest).toBe("function");
    expect(typeof cjs.buildCanonicalQuery).toBe("function");
    expect(typeof cjs.signWebhook).toBe("function");
    expect(typeof cjs.verifyWebhookSignature).toBe("function");

    const signed = await cjs.signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices",
      body: '{"amount":"10.00"}',
    });
    expect(signed.signature).toBe("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");

    const app = new Elysia().use(
      cjs.paymosWebhook({
        webhookSecret: "whsec_cjs",
        nowSeconds: 1700000000,
        onEvent: () => ({ ok: true }),
      }),
    );
    const body =
      '{"event_id":"evt_cjs","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const whSig = await cjs.signWebhook({
      secret: "whsec_cjs",
      timestamp: 1700000000,
      rawBody: body,
    });
    const res = await app.handle(
      new Request("http://localhost/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": whSig.header },
        body,
      }),
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
  });
});

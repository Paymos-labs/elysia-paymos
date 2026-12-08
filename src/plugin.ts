import { Elysia } from "elysia";
import { PaymosClient } from "./client.js";
import { PaymosConfigurationError } from "./errors.js";
import type { PaymosClientOptions } from "./types.js";

export type PaymosPluginScope = "scoped" | "global";

export interface PaymosPluginBaseOptions {
  /** Custom Elysia plugin name for deduplication. Defaults to `"@paymos/elysia"`. */
  name?: string;
  /**
   * Custom non-secret deduplication seed passed to `new Elysia({ name, seed })`.
   * Defaults to a monotonic per-`PaymosClient` identifier so distinct clients never collide,
   * while reusing the same `PaymosClient` instance or explicit `seed` deduplicates cleanly.
   */
  seed?: unknown;
  /**
   * Elysia plugin lifecycle scope (`"scoped"` or `"global"`). Defaults to `"scoped"`.
   */
  as?: PaymosPluginScope;
}

export type PaymosPluginOptions =
  | (PaymosClientOptions & PaymosPluginBaseOptions & { client?: never })
  | (PaymosPluginBaseOptions & { client: PaymosClient });

const clientSeedIds = new WeakMap<PaymosClient, number>();
let nextClientSeedId = 1;

function getClientSeedId(client: PaymosClient): number {
  let id = clientSeedIds.get(client);
  if (id === undefined) {
    id = nextClientSeedId;
    nextClientSeedId += 1;
    clientSeedIds.set(client, id);
  }
  return id;
}

function createScopedPlugin(name: string, seed: unknown, client: PaymosClient) {
  return new Elysia({ name, seed }).derive({ as: "scoped" }, () => ({ paymos: client }));
}

function createGlobalPlugin(name: string, seed: unknown, client: PaymosClient) {
  return new Elysia({ name, seed }).derive({ as: "global" }, () => ({ paymos: client }));
}

export type PaymosScopedPlugin = ReturnType<typeof createScopedPlugin>;
export type PaymosGlobalPlugin = ReturnType<typeof createGlobalPlugin>;

/**
 * Official Elysia plugin that attaches a typed `paymos` (`PaymosClient`) instance to route
 * handlers using `new Elysia({ name: '@paymos/elysia', seed })` and scoped/global derivation.
 *
 * Distinct `PaymosClient` instances receive distinct non-secret seeds automatically so sibling
 * `.group()` scopes (for example Sandbox vs Production) stay isolated, while passing an explicit
 * `seed` or reusing the same `PaymosClient` instance deduplicates cleanly.
 */
export function paymos(
  options: PaymosPluginOptions & { as: "global" },
): PaymosGlobalPlugin;
export function paymos(
  options: PaymosPluginOptions & { as?: "scoped" },
): PaymosScopedPlugin;
export function paymos(
  options: PaymosPluginOptions,
): PaymosScopedPlugin | PaymosGlobalPlugin {
  if (!options || typeof options !== "object") {
    throw new PaymosConfigurationError("paymos() plugin options are required.");
  }

  const name = options.name ?? "@paymos/elysia";
  if (typeof name !== "string" || name.trim() === "") {
    throw new PaymosConfigurationError("paymos() plugin name must be a non-empty string.");
  }

  const scope = options.as ?? "scoped";
  if (scope !== "scoped" && scope !== "global") {
    throw new PaymosConfigurationError("paymos() plugin `as` option must be 'scoped' or 'global'.");
  }

  const client =
    "client" in options && options.client !== undefined
      ? options.client
      : new PaymosClient(options as PaymosClientOptions);

  if (!(client instanceof PaymosClient)) {
    throw new PaymosConfigurationError("paymos() `client` must be a PaymosClient instance.");
  }

  // Never include secrets in Elysia's plugin seed; use a monotonic per-instance ID by default.
  const seed = options.seed ?? `${name}|client#${getClientSeedId(client)}|${scope}`;

  return scope === "global"
    ? createGlobalPlugin(name, seed, client)
    : createScopedPlugin(name, seed, client);
}

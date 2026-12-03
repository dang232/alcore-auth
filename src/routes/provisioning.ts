// Internal server-to-server provisioning ledger endpoints (2026-12
// provisioning incident, contract waves/provisioning-contract.md section B).
//
// Auth stays who-only: these routes only record/read the pull-lazy ledger.
// The caller authenticates with the shared secret in AUTH_PROVISION_SECRET;
// the comparison is constant-time and fails closed when the env is unset.
// Canonical keys are always derived here, never accepted from the caller.
// Nothing in this file logs request bodies, headers, or secret values.

import { Hono } from "hono";
import type { Context } from "hono";
import { hashEqual } from "../lib/crypto";
import {
  deriveProvisionKey,
  IllegalProvisionTransitionError,
  isProvisionProduct,
  isProvisionState,
  type ProvisionProduct,
  type ProvisionState,
} from "../lib/provision-ledger";
import { provisioningLedgerStore } from "../lib/store";

export const provisioningRoutes = new Hono();

const UNAUTHORIZED = { error: "unauthorized" } as const;
const VALIDATION_ERROR = { error: "validation_error" } as const;
const ILLEGAL_TRANSITION = { error: "illegal_transition" } as const;

/** Env is read per request (tests inject); a blank value disables the API. */
function provisionSecret(): string {
  return (process.env["AUTH_PROVISION_SECRET"] ?? "").trim();
}

function authorized(c: Context): boolean {
  const configured = provisionSecret();
  if (configured === "") return false;
  const header = c.req.header("authorization") ?? "";
  const match = /^Bearer (.+)$/.exec(header.trim());
  if (match === null) return false;
  return hashEqual(match[1], configured);
}

async function readJsonObject(c: Context): Promise<Record<string, unknown> | null> {
  try {
    const body: unknown = await c.req.json();
    return typeof body === "object" && body !== null && !Array.isArray(body)
      ? (body as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** Auth ids are opaque 1..128-char strings, matching the ledger column. */
function validAuthUserId(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= 128 && value.trim() !== "";
}

interface ParsedWrite {
  readonly authUserId: string;
  readonly product: ProvisionProduct;
  readonly state: ProvisionState;
}

function parseWrite(body: Record<string, unknown>): ParsedWrite | null {
  const { authUserId, product, state, reason, attemptCount } = body;
  if (!validAuthUserId(authUserId)) return null;
  if (!isProvisionProduct(product)) return null;
  if (!isProvisionState(state)) return null;
  if (reason !== undefined && (typeof reason !== "string" || reason.length > 128)) return null;
  if (
    attemptCount !== undefined &&
    (typeof attemptCount !== "number" || !Number.isInteger(attemptCount) || attemptCount < 0)
  ) {
    return null;
  }
  return { authUserId, product, state };
}

provisioningRoutes.use("*", async (c, next) => {
  if (!authorized(c)) return c.json(UNAUTHORIZED, 401);
  await next();
});

// POST /internal/provisioning-ledger
provisioningRoutes.post("/provisioning-ledger", async (c) => {
  const body = await readJsonObject(c);
  if (body === null) return c.json(VALIDATION_ERROR, 400);
  const parsed = parseWrite(body);
  if (parsed === null) return c.json(VALIDATION_ERROR, 400);

  const key = deriveProvisionKey(parsed.authUserId, parsed.product);
  try {
    const row = await provisioningLedgerStore.apply({ key, ...parsed });
    return c.json({ key: row.key, state: row.state }, 200);
  } catch (error) {
    if (error instanceof IllegalProvisionTransitionError) {
      return c.json(ILLEGAL_TRANSITION, 409);
    }
    console.error("[provisioning-ledger] store failure");
    return c.json({ error: "internal_error" }, 500);
  }
});

// GET /internal/provisioning-ledger?authUserId=<id>&product=<product>
provisioningRoutes.get("/provisioning-ledger", async (c) => {
  const authUserId = c.req.query("authUserId");
  const product = c.req.query("product");
  if (!validAuthUserId(authUserId) || !isProvisionProduct(product)) {
    return c.json(VALIDATION_ERROR, 400);
  }

  const key = deriveProvisionKey(authUserId, product);
  try {
    const row = await provisioningLedgerStore.find(authUserId, product);
    if (row === undefined) {
      // UNPROVISIONED is row absence, never a stored state.
      return c.json({ state: "UNPROVISIONED" as const, key }, 200);
    }
    return c.json(
      { state: row.state, key: row.key, updatedAt: new Date(row.updatedAt).toISOString() },
      200,
    );
  } catch {
    console.error("[provisioning-ledger] store failure");
    return c.json({ error: "internal_error" }, 500);
  }
});

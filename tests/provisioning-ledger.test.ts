// Internal S2S provisioning-ledger endpoints (contract section B).
// Auth checks: product-bound secrets (AUTH_PROVISION_SECRET_TOKENPANEL /
// AUTH_PROVISION_SECRET_LIBRE) with the shared AUTH_PROVISION_SECRET as a
// fallback only while a product's bound value is unset; a product-bound
// credential presented for the other product -> 401. Fail closed when no
// credential is configured, constant-time compare. Keys are derived
// server-side; UNPROVISIONED is row absence. Runs on the default SQLite
// backend and, when the suite is preloaded with tests/pg-setup.ts, on
// PostgreSQL without modification.

process.env["JWT_SECRET"] = "test-only-dummy-secret-0123456789abcdef";
process.env["ALLOW_WEAK_JWT_SECRET"] = "1";
process.env["NODE_ENV"] = "test";

import { describe, test, expect, beforeEach, afterEach, spyOn } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { app } from "../src/index";
import { getIssuer } from "../src/config";
import { resetStoresForTests, provisioningLedgerStore } from "../src/lib/store";
import {
  deriveProvisionKey,
  IllegalProvisionTransitionError,
} from "../src/lib/provision-ledger";
import { createPgStores, pgliteConn } from "../src/lib/pg-store";

await resetStoresForTests();

const PATH = "/internal/provisioning-ledger";
const TOKENPANEL_SECRET_ENV = "AUTH_PROVISION_SECRET_TOKENPANEL";
const LIBRE_SECRET_ENV = "AUTH_PROVISION_SECRET_LIBRE";
let secret = "";

beforeEach(async () => {
  // Injected per test; never a real secret and never committed to config.
  secret = `test-provision-secret-${crypto.randomUUID()}`;
  process.env["AUTH_PROVISION_SECRET"] = secret;
  delete process.env[TOKENPANEL_SECRET_ENV];
  delete process.env[LIBRE_SECRET_ENV];
  await resetStoresForTests();
});

afterEach(() => {
  delete process.env["AUTH_PROVISION_SECRET"];
  delete process.env[TOKENPANEL_SECRET_ENV];
  delete process.env[LIBRE_SECRET_ENV];
});

async function postLedger(body: unknown, token: string | null = secret): Promise<Response> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token !== null) headers["authorization"] = `Bearer ${token}`;
  return app.request(PATH, { method: "POST", headers, body: JSON.stringify(body) });
}

async function getLedger(
  authUserId: string,
  product: string,
  token: string | null = secret,
): Promise<Response> {
  const url = `${PATH}?authUserId=${encodeURIComponent(authUserId)}&product=${encodeURIComponent(product)}`;
  const headers: Record<string, string> = {};
  if (token !== null) headers["authorization"] = `Bearer ${token}`;
  return app.request(url, { headers });
}

function writeBody(authUserId: string, product = "tokenpanel", state = "PENDING"): Record<string, unknown> {
  return { authUserId, product, state };
}

describe("provisioning ledger: shared-secret auth", () => {
  test("missing AUTH_PROVISION_SECRET fails closed on POST and GET", async () => {
    delete process.env["AUTH_PROVISION_SECRET"];
    const id = crypto.randomUUID();
    const post = await postLedger(writeBody(id), "anything");
    expect(post.status).toBe(401);
    expect(await post.json()).toEqual({ error: "unauthorized" });
    const get = await getLedger(id, "tokenpanel", "anything");
    expect(get.status).toBe(401);
    expect(await get.json()).toEqual({ error: "unauthorized" });
  });

  test("wrong secret is rejected with the same body", async () => {
    const id = crypto.randomUUID();
    for (const token of ["", "wrong", `${secret}x`, secret.slice(0, -1)]) {
      const post = await postLedger(writeBody(id), token);
      expect(post.status).toBe(401);
      expect(await post.json()).toEqual({ error: "unauthorized" });
      const get = await getLedger(id, "tokenpanel", token);
      expect(get.status).toBe(401);
      expect(await get.json()).toEqual({ error: "unauthorized" });
    }
    expect((await getLedger(id, "tokenpanel")).status).toBe(200);
  });
});

describe("provisioning ledger: per-product credentials", () => {
  test("product-bound secrets authorize only their own product", async () => {
    const shared = `test-shared-${crypto.randomUUID()}`;
    const tokenpanel = `test-tokenpanel-${crypto.randomUUID()}`;
    const libre = `test-libre-${crypto.randomUUID()}`;
    process.env["AUTH_PROVISION_SECRET"] = shared;
    process.env[TOKENPANEL_SECRET_ENV] = tokenpanel;
    process.env[LIBRE_SECRET_ENV] = libre;

    const tpId = crypto.randomUUID();
    expect((await postLedger(writeBody(tpId, "tokenpanel"), tokenpanel)).status).toBe(200);
    expect((await getLedger(tpId, "tokenpanel", tokenpanel)).status).toBe(200);

    const libreId = crypto.randomUUID();
    expect((await postLedger(writeBody(libreId, "libre"), libre)).status).toBe(200);
    expect((await getLedger(libreId, "libre", libre)).status).toBe(200);

    // Cross-product: a product-bound credential never reaches the other product.
    const crossPost = await postLedger(writeBody(crypto.randomUUID(), "libre"), tokenpanel);
    expect(crossPost.status).toBe(401);
    expect(await crossPost.json()).toEqual({ error: "unauthorized" });
    expect((await getLedger(libreId, "libre", tokenpanel)).status).toBe(401);
    expect((await postLedger(writeBody(crypto.randomUUID(), "tokenpanel"), libre)).status).toBe(401);
    expect((await getLedger(tpId, "tokenpanel", libre)).status).toBe(401);

    // The shared value is not accepted while the per-product value is set.
    expect((await postLedger(writeBody(crypto.randomUUID(), "tokenpanel"), shared)).status).toBe(401);
    expect((await getLedger(tpId, "tokenpanel", shared)).status).toBe(401);
    expect((await getLedger(libreId, "libre", shared)).status).toBe(401);
  });

  test("shared secret is the fallback when the per-product value is unset", async () => {
    const id = crypto.randomUUID();
    expect((await postLedger(writeBody(id, "tokenpanel"))).status).toBe(200);
    expect((await postLedger(writeBody(crypto.randomUUID(), "libre"))).status).toBe(200);
    expect((await getLedger(id, "tokenpanel")).status).toBe(200);
    expect((await getLedger(id, "libre")).status).toBe(200);
  });

  test("one bound product rejects the shared value while the other still falls back", async () => {
    const tokenpanel = `test-tokenpanel-${crypto.randomUUID()}`;
    process.env[TOKENPANEL_SECRET_ENV] = tokenpanel;

    const tpId = crypto.randomUUID();
    expect((await postLedger(writeBody(tpId, "tokenpanel"), tokenpanel)).status).toBe(200);
    // Bound value set -> shared is not a fallback for tokenpanel.
    expect((await postLedger(writeBody(crypto.randomUUID(), "tokenpanel"), secret)).status).toBe(401);
    expect((await getLedger(tpId, "tokenpanel", secret)).status).toBe(401);

    // Libre bound value unset -> shared still authorizes libre, never the reverse.
    expect((await postLedger(writeBody(crypto.randomUUID(), "libre"), secret)).status).toBe(200);
    expect((await postLedger(writeBody(crypto.randomUUID(), "libre"), tokenpanel)).status).toBe(401);
  });

  test("a product with neither credential configured fails closed", async () => {
    delete process.env["AUTH_PROVISION_SECRET"];
    const tokenpanel = `test-tokenpanel-${crypto.randomUUID()}`;
    process.env[TOKENPANEL_SECRET_ENV] = tokenpanel;

    const tpId = crypto.randomUUID();
    expect((await postLedger(writeBody(tpId, "tokenpanel"), tokenpanel)).status).toBe(200);
    // Libre has no bound value and no shared fallback -> 401.
    expect((await postLedger(writeBody(crypto.randomUUID(), "libre"), tokenpanel)).status).toBe(401);
    expect((await getLedger(tpId, "libre", tokenpanel)).status).toBe(401);
  });
});

describe("provisioning ledger: validation", () => {
  test("malformed and out-of-domain payloads -> 400 validation_error", async () => {
    const id = crypto.randomUUID();
    const badBodies: unknown[] = [
      [],
      { product: "tokenpanel", state: "PENDING" },
      writeBody(""),
      writeBody("x".repeat(129)),
      writeBody("   "),
      { ...writeBody(id), product: "stripe" },
      { ...writeBody(id), product: "UNKNOWN" },
      { ...writeBody(id), state: "UNPROVISIONED" },
      { ...writeBody(id), state: "pending" },
      { ...writeBody(id), reason: "r".repeat(129) },
      { ...writeBody(id), reason: 42 },
      { ...writeBody(id), attemptCount: -1 },
      { ...writeBody(id), attemptCount: 1.5 },
      { ...writeBody(id), attemptCount: "2" },
    ];
    for (const body of badBodies) {
      const res = await postLedger(body);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "validation_error" });
    }
    const invalidJson = await app.request(PATH, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${secret}` },
      body: "{not-json",
    });
    expect(invalidJson.status).toBe(400);
    expect(await invalidJson.json()).toEqual({ error: "validation_error" });

    expect((await getLedger("", "tokenpanel")).status).toBe(400);
    expect((await getLedger(id, "stripe")).status).toBe(400);
  });

  test("optional reason (<=128) and attemptCount (non-negative int) are accepted", async () => {
    const id = crypto.randomUUID();
    const res = await postLedger({
      ...writeBody(id),
      reason: "provision_downstream_failed",
      attemptCount: 2,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ key: `customer-provision:${id}`, state: "PENDING" });
  });
});

describe("provisioning ledger: state machine + reads", () => {
  test("PENDING -> PROVISIONED returns 200 and GET reflects the row", async () => {
    const id = crypto.randomUUID();
    const pending = await postLedger(writeBody(id));
    expect(pending.status).toBe(200);
    expect(await pending.json()).toEqual({ key: `customer-provision:${id}`, state: "PENDING" });

    const readPending = await getLedger(id, "tokenpanel");
    expect(readPending.status).toBe(200);
    const pendingBody = (await readPending.json()) as Record<string, unknown>;
    expect(pendingBody["state"]).toBe("PENDING");
    expect(pendingBody["key"]).toBe(`customer-provision:${id}`);
    expect(typeof pendingBody["updatedAt"]).toBe("string");

    const provisioned = await postLedger(writeBody(id, "tokenpanel", "PROVISIONED"));
    expect(provisioned.status).toBe(200);
    expect(await provisioned.json()).toEqual({ key: `customer-provision:${id}`, state: "PROVISIONED" });

    const readProvisioned = await getLedger(id, "tokenpanel");
    const provisionedBody = (await readProvisioned.json()) as Record<string, unknown>;
    expect(provisionedBody["state"]).toBe("PROVISIONED");
    expect(provisionedBody["key"]).toBe(`customer-provision:${id}`);
    expect(new Date(String(provisionedBody["updatedAt"])).getTime()).toBeGreaterThanOrEqual(
      new Date(String(pendingBody["updatedAt"])).getTime(),
    );
    expect(await provisioningLedgerStore.find(id, "tokenpanel")).toMatchObject({ state: "PROVISIONED" });
  });

  test("repeating the stored state returns 200 with the existing row (no mutation)", async () => {
    const id = crypto.randomUUID();
    expect((await postLedger(writeBody(id))).status).toBe(200);
    const pendingRow = await provisioningLedgerStore.find(id, "tokenpanel");
    expect(pendingRow).toMatchObject({ state: "PENDING", key: `customer-provision:${id}` });

    const repeatPending = await postLedger(writeBody(id));
    expect(repeatPending.status).toBe(200);
    expect(await repeatPending.json()).toEqual({ key: `customer-provision:${id}`, state: "PENDING" });
    const afterPendingRepeat = await provisioningLedgerStore.find(id, "tokenpanel");
    expect(afterPendingRepeat?.updatedAt).toBe(pendingRow?.updatedAt);

    expect((await postLedger(writeBody(id, "tokenpanel", "PROVISIONED"))).status).toBe(200);
    const provisionedRow = await provisioningLedgerStore.find(id, "tokenpanel");
    const repeatProvisioned = await postLedger(writeBody(id, "tokenpanel", "PROVISIONED"));
    expect(repeatProvisioned.status).toBe(200);
    expect(await repeatProvisioned.json()).toEqual({ key: `customer-provision:${id}`, state: "PROVISIONED" });
    const afterProvisionedRepeat = await provisioningLedgerStore.find(id, "tokenpanel");
    expect(afterProvisionedRepeat?.updatedAt).toBe(provisionedRow?.updatedAt);

    const failedId = crypto.randomUUID();
    expect((await postLedger(writeBody(failedId))).status).toBe(200);
    expect((await postLedger(writeBody(failedId, "tokenpanel", "FAILED"))).status).toBe(200);
    const failedRow = await provisioningLedgerStore.find(failedId, "tokenpanel");
    const repeatFailed = await postLedger(writeBody(failedId, "tokenpanel", "FAILED"));
    expect(repeatFailed.status).toBe(200);
    expect(await repeatFailed.json()).toEqual({ key: `customer-provision:${failedId}`, state: "FAILED" });
    expect((await provisioningLedgerStore.find(failedId, "tokenpanel"))?.updatedAt).toBe(failedRow?.updatedAt);
  });

  test("illegal transitions -> 409 illegal_transition and never mutate the row", async () => {
    const firstContact = crypto.randomUUID();
    const direct = await postLedger(writeBody(firstContact, "tokenpanel", "PROVISIONED"));
    expect(direct.status).toBe(409);
    expect(await direct.json()).toEqual({ error: "illegal_transition" });
    expect(await provisioningLedgerStore.find(firstContact, "tokenpanel")).toBeUndefined();

    const id = crypto.randomUUID();
    expect((await postLedger(writeBody(id))).status).toBe(200);
    expect((await postLedger(writeBody(id, "tokenpanel", "PROVISIONED"))).status).toBe(200);
    const backwards = await postLedger(writeBody(id, "tokenpanel", "PENDING"));
    expect(backwards.status).toBe(409);
    expect(await backwards.json()).toEqual({ error: "illegal_transition" });

    const failedId = crypto.randomUUID();
    expect((await postLedger(writeBody(failedId))).status).toBe(200);
    expect((await postLedger(writeBody(failedId, "tokenpanel", "FAILED"))).status).toBe(200);
    const skipRetry = await postLedger(writeBody(failedId, "tokenpanel", "PROVISIONED"));
    expect(skipRetry.status).toBe(409);

    const read = (await (await getLedger(id, "tokenpanel")).json()) as Record<string, unknown>;
    expect(read["state"]).toBe("PROVISIONED");
  });

  test("GET with no row -> UNPROVISIONED with the derived key", async () => {
    const id = crypto.randomUUID();
    const res = await getLedger(id, "tokenpanel");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ state: "UNPROVISIONED", key: `customer-provision:${id}` });
  });

  test("key derivation is server-side for tokenpanel and libre", async () => {
    const id = crypto.randomUUID();
    const libreKey = `libre-provision:${getIssuer()}|${id}`;

    expect(deriveProvisionKey(id, "tokenpanel")).toBe(`customer-provision:${id}`);
    expect(deriveProvisionKey(id, "libre")).toBe(libreKey);

    const tp = await postLedger(writeBody(id, "tokenpanel"));
    expect((await tp.json()) as Record<string, unknown>).toEqual({
      key: `customer-provision:${id}`,
      state: "PENDING",
    });

    const libre = await postLedger(writeBody(id, "libre"));
    expect(libre.status).toBe(200);
    expect(await libre.json()).toEqual({ key: libreKey, state: "PENDING" });

    const libreRead = (await (await getLedger(id, "libre")).json()) as Record<string, unknown>;
    expect(libreRead).toMatchObject({ state: "PENDING", key: libreKey });

    // A caller cannot smuggle its own key: unknown body fields are ignored.
    const forgedId = crypto.randomUUID();
    const forged = await postLedger({ ...writeBody(forgedId), key: "customer-provision:attacker" });
    expect(forged.status).toBe(200);
    expect((await forged.json()) as Record<string, unknown>).toEqual({
      key: `customer-provision:${forgedId}`,
      state: "PENDING",
    });
  });

  test("no secret, request body, or auth id is written to logs", async () => {
    const spies = [
      spyOn(console, "log").mockImplementation(() => {}),
      spyOn(console, "warn").mockImplementation(() => {}),
      spyOn(console, "error").mockImplementation(() => {}),
    ];
    const id = crypto.randomUUID();
    let output = "";
    try {
      await postLedger(writeBody(id), "wrong-secret");
      const ok = await postLedger({ ...writeBody(id), reason: "provision_downstream_failed" });
      expect(ok.status).toBe(200);
      const responseText = await ok.text();
      expect(responseText).not.toContain(secret);
      await getLedger(id, "tokenpanel");
      output = spies
        .flatMap((spy) => spy.mock.calls)
        .map((args) => args.map((arg) => String(arg)).join(" "))
        .join("\n");
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
    expect(output).not.toContain(secret);
    expect(output).not.toContain("wrong-secret");
    expect(output).not.toContain(id);
    expect(output).not.toContain("provision_downstream_failed");
  });
});

describe("provisioning ledger: postgres store path", () => {
  test("PGlite store inserts PENDING, transitions, and rejects illegal writes", async () => {
    const { PGlite } = await import("@electric-sql/pglite");
    const db = new PGlite();
    await db.exec(readFileSync(join(import.meta.dir, "..", "src", "lib", "pg-schema.sql"), "utf8"));
    await db.exec(
      readFileSync(join(import.meta.dir, "..", "src", "lib", "pg-schema-002-provisioning-ledger.sql"), "utf8"),
    );
    const stores = createPgStores(pgliteConn(db));
    try {
      const id = crypto.randomUUID();
      const key = deriveProvisionKey(id, "tokenpanel");
      const pending = await stores.provisioningLedgerStore.apply({
        key, authUserId: id, product: "tokenpanel", state: "PENDING",
      });
      expect(pending).toMatchObject({ key, authUserId: id, product: "tokenpanel", state: "PENDING" });
      expect(await stores.provisioningLedgerStore.find(id, "tokenpanel")).toMatchObject({ state: "PENDING" });

      // Same-state repeat is idempotent: 200 semantics, row untouched.
      const pendingAgain = await stores.provisioningLedgerStore.apply({
        key, authUserId: id, product: "tokenpanel", state: "PENDING",
      });
      expect(pendingAgain).toMatchObject({ key, authUserId: id, product: "tokenpanel", state: "PENDING" });
      expect(pendingAgain.updatedAt).toBe(pending.updatedAt);

      const provisioned = await stores.provisioningLedgerStore.apply({
        key, authUserId: id, product: "tokenpanel", state: "PROVISIONED",
      });
      expect(provisioned.state).toBe("PROVISIONED");
      expect(provisioned.updatedAt).toBeGreaterThanOrEqual(pending.updatedAt);

      const provisionedAgain = await stores.provisioningLedgerStore.apply({
        key, authUserId: id, product: "tokenpanel", state: "PROVISIONED",
      });
      expect(provisionedAgain.state).toBe("PROVISIONED");
      expect(provisionedAgain.updatedAt).toBe(provisioned.updatedAt);

      const failedId = crypto.randomUUID();
      const failedKey = deriveProvisionKey(failedId, "tokenpanel");
      const failedPending = await stores.provisioningLedgerStore.apply({
        key: failedKey, authUserId: failedId, product: "tokenpanel", state: "PENDING",
      });
      const failed = await stores.provisioningLedgerStore.apply({
        key: failedKey, authUserId: failedId, product: "tokenpanel", state: "FAILED",
      });
      const failedAgain = await stores.provisioningLedgerStore.apply({
        key: failedKey, authUserId: failedId, product: "tokenpanel", state: "FAILED",
      });
      expect(failed.state).toBe("FAILED");
      expect(failedAgain.state).toBe("FAILED");
      expect(failedAgain.updatedAt).toBe(failed.updatedAt);
      expect(failed.updatedAt).toBeGreaterThanOrEqual(failedPending.updatedAt);

      await expect(
        stores.provisioningLedgerStore.apply({ key, authUserId: id, product: "tokenpanel", state: "PENDING" }),
      ).rejects.toBeInstanceOf(IllegalProvisionTransitionError);

      const freshId = crypto.randomUUID();
      await expect(
        stores.provisioningLedgerStore.apply({
          key: deriveProvisionKey(freshId, "libre"),
          authUserId: freshId,
          product: "libre",
          state: "FAILED",
        }),
      ).rejects.toBeInstanceOf(IllegalProvisionTransitionError);
      expect(await stores.provisioningLedgerStore.find(freshId, "libre")).toBeUndefined();
    } finally {
      await db.close();
    }
  });
});

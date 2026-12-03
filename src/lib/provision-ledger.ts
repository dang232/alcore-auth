// Provisioning ledger domain helpers (internal S2S contract, 2026-12 provision
// incident). The DDL + state machine live in provision-ledger-schema.ts /
// pg-schema-002-provisioning-ledger.sql; this module owns only the shared
// constants, canonical key derivation and the store interface. Auth stays
// who-only: no outbound calls, no product business logic.
//
// Canonical keys are derived server-side, never accepted from the caller:
//   tokenpanel -> customer-provision:{authUserId}
//   libre      -> libre-provision:{issuer|sub}  (sub is the Auth user id)
//
// reason/attemptCount travel in the POST body for caller correlation and are
// validated by the route, but the schema has no columns for them: the ledger
// stores opaque ids + state + timestamps only.

import { getIssuer } from "../config";
import { buildProvisionKey } from "./provision-hook";

export const PROVISION_PRODUCTS = ["tokenpanel", "libre"] as const;
export type ProvisionProduct = (typeof PROVISION_PRODUCTS)[number];

/** States a product may report. UNPROVISIONED is never stored (row absence). */
export const PROVISION_STATES = ["PENDING", "PROVISIONED", "FAILED", "CONFLICT"] as const;
export type ProvisionState = (typeof PROVISION_STATES)[number];

/** Legal stored transitions, identical to both DB trigger guards. */
export const PROVISION_TRANSITIONS: Readonly<Record<ProvisionState, readonly ProvisionState[]>> = {
  PENDING: ["PROVISIONED", "FAILED", "CONFLICT"],
  FAILED: ["PENDING", "CONFLICT"],
  CONFLICT: ["PENDING"],
  PROVISIONED: [],
};

export function isProvisionProduct(value: unknown): value is ProvisionProduct {
  return typeof value === "string" && (PROVISION_PRODUCTS as readonly string[]).includes(value);
}

export function isProvisionState(value: unknown): value is ProvisionState {
  return typeof value === "string" && (PROVISION_STATES as readonly string[]).includes(value);
}

export function canTransition(from: ProvisionState, to: ProvisionState): boolean {
  return PROVISION_TRANSITIONS[from].includes(to);
}

/** True for the SQLite/PostgreSQL trigger guard's rejection messages. */
export function isLedgerGuardError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /illegal state transition|must start at PENDING/i.test(message);
}

/** Server-side canonical key. The caller never supplies this value. */
export function deriveProvisionKey(
  authUserId: string,
  product: ProvisionProduct,
  issuer: string = getIssuer(),
): string {
  return product === "tokenpanel" ? buildProvisionKey(authUserId) : `libre-provision:${issuer}|${authUserId}`;
}

export interface ProvisionLedgerRow {
  readonly key: string;
  readonly authUserId: string;
  readonly product: ProvisionProduct;
  readonly state: ProvisionState;
  /** Epoch milliseconds. */
  readonly createdAt: number;
  /** Epoch milliseconds. */
  readonly updatedAt: number;
}

export interface ApplyProvisionStateInput {
  readonly key: string;
  readonly authUserId: string;
  readonly product: ProvisionProduct;
  readonly state: ProvisionState;
}

/** Raised when a write would violate the ledger state machine (HTTP 409). */
export class IllegalProvisionTransitionError extends Error {
  constructor(message = "illegal provisioning ledger transition") {
    super(message);
    this.name = "IllegalProvisionTransitionError";
  }
}

export interface ProvisioningLedgerStore {
  find(authUserId: string, product: ProvisionProduct): Promise<ProvisionLedgerRow | undefined>;
  /** Insert at PENDING or apply one legal transition; illegal -> throws. */
  apply(input: ApplyProvisionStateInput): Promise<ProvisionLedgerRow>;
}

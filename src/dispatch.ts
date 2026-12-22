import { canonicalJson, digest } from "@absolutejs/agency";
import { AgentExchangeError } from "./errors";
import type { AgentExchangeRequest } from "./types";

export type ExchangeStep =
  "source" | "transport" | "receive" | "sink" | "credential" | "provider";
export type ExchangeAuthorization = {
  prepared: AgentExchangeRequest;
  authorizationId: string;
  expiresAt: number;
};
export type ExchangeGuard =
  | "synthetic"
  | {
      tenantId: string;
      callerId: string;
      authorize(input: {
        tenantId: string;
        callerId: string;
        exchangeId: string;
        step: ExchangeStep;
      }): Promise<ExchangeAuthorization>;
      projectReference:
        | "omit"
        | ((
            value: string,
            request: AgentExchangeRequest,
          ) => string | undefined);
    };
export type ExchangeLedger<R> = {
  durable: true;
  execute(
    operation: {
      name: string;
      fingerprint: string;
      approval: {
        tenant: string;
        account: string;
        authorizationId: string;
        businessKey: string;
        expiresAt: number;
      };
    },
    run: (key: string) => Promise<R>,
  ): Promise<R>;
};
export type ExchangeExecution<R> =
  | { guard: "synthetic"; ledger?: never }
  | { guard: Exclude<ExchangeGuard, string>; ledger: ExchangeLedger<R> };
const deny = (): never => {
  throw new AgentExchangeError("consent_failed");
};
const id = (value: unknown): value is string =>
  typeof value === "string" &&
  value.trim().length > 0 &&
  value.length <= 512 &&
  !/[\u0000-\u001f\u007f]/u.test(value);
export function checkExchangeGuard(guard: ExchangeGuard) {
  if (
    guard !== "synthetic" &&
    (!id(guard?.tenantId) ||
      !id(guard.callerId) ||
      typeof guard.authorize !== "function" ||
      (guard.projectReference !== "omit" &&
        typeof guard.projectReference !== "function"))
  )
    deny();
}
export const exchangeRequestDigest = (request: AgentExchangeRequest) =>
  digest(["exchange.v3", request]);
export async function authorizeExchange(
  guard: ExchangeGuard,
  request: AgentExchangeRequest,
  step: ExchangeStep,
  now: () => number,
  previous?: ExchangeAuthorization,
): Promise<ExchangeAuthorization> {
  try {
    checkExchangeGuard(guard);
    const grant =
      guard === "synthetic"
        ? {
            authorizationId: request.exchangeId,
            expiresAt: request.expiresAt,
            prepared: request,
          }
        : structuredClone(
            await guard.authorize({
              tenantId: guard.tenantId,
              callerId: guard.callerId,
              exchangeId: request.exchangeId,
              step,
            }),
          );
    const time = now();
    if (
      !Number.isSafeInteger(time) ||
      !Number.isSafeInteger(grant.expiresAt) ||
      !id(grant.authorizationId) ||
      !Number.isSafeInteger(request.expiresAt) ||
      request.expiresAt <= time ||
      grant.expiresAt <= time ||
      request.createdAt > time ||
      canonicalJson(grant.prepared) !== canonicalJson(request) ||
      (previous &&
        (previous.expiresAt <= time ||
          previous.authorizationId !== grant.authorizationId))
    )
      return deny();
    return grant;
  } catch {
    return deny();
  }
}
export function projectExchangeReference(
  guard: ExchangeGuard,
  request: AgentExchangeRequest,
  value?: string,
) {
  if (value === undefined) return {};
  if (!id(value)) throw new AgentExchangeError("sink_failed");
  const reference =
    guard === "synthetic"
      ? value
      : guard.projectReference === "omit"
        ? undefined
        : guard.projectReference(value, structuredClone(request));
  if (reference === undefined) return {};
  if (!id(reference)) throw new AgentExchangeError("sink_failed");
  return { reference };
}
export function createExchangeDispatch<R>(
  options: ExchangeExecution<R>,
  role: "broker" | "receiver",
) {
  const { ledger, guard } = options;
  checkExchangeGuard(guard);
  const synthetic = new Map<
    string,
    { fingerprint: string; result: Promise<R> }
  >();
  if (
    guard !== "synthetic" &&
    (ledger?.durable !== true || typeof ledger.execute !== "function")
  )
    deny();
  return async (
    request: AgentExchangeRequest,
    grant: ExchangeAuthorization,
    run: (key: string) => Promise<R>,
    binding = "",
  ) => {
    const name = "exchange." + role;
    const fingerprint = await digest([request, binding]);
    const businessKey = await digest([name, request.exchangeId]);
    if (guard === "synthetic") {
      const old = synthetic.get(businessKey);
      if (old && old.fingerprint !== fingerprint)
        throw new AgentExchangeError("replay_detected");
      const result =
        old?.result ?? Promise.resolve().then(() => run(businessKey));
      synthetic.set(businessKey, { fingerprint, result });
      return structuredClone(await result);
    }
    const authorizationId = await digest([
      name,
      request.mandateId
        ? [request.mandateId, request.exchangeId]
        : grant.authorizationId,
    ]);
    return ledger.execute(
      {
        name,
        fingerprint,
        approval: {
          tenant: guard.tenantId,
          account: guard.callerId,
          businessKey,
          authorizationId,
          expiresAt: Math.min(request.expiresAt, grant.expiresAt),
        },
      },
      run,
    );
  };
}
export function validateExchangeReceipt(
  r: import("./types").AgentExchangeReceipt,
  request: AgentExchangeRequest,
  requestDigest: string,
  now: number,
) {
  if (
    !r ||
    Object.keys(r).some(
      (k) =>
        ![
          "requestDigest",
          "assurance",
          "completedAt",
          "consentId",
          "exchangeId",
          "maximumUses",
          "modelObservedSecret",
          "processingMode",
          "reference",
          "status",
        ].includes(k),
    ) ||
    r.requestDigest !== requestDigest ||
    canonicalJson(r.assurance) !== canonicalJson(request.assurance) ||
    r.exchangeId !== request.exchangeId ||
    r.maximumUses !== 1 ||
    r.modelObservedSecret !== false ||
    r.processingMode !== "tool-confined" ||
    r.status !== "submitted" ||
    !Number.isSafeInteger(r.completedAt) ||
    r.completedAt < request.createdAt ||
    r.completedAt > now ||
    r.completedAt >= request.expiresAt ||
    !id(r.consentId) ||
    (r.reference !== undefined && !id(r.reference))
  )
    throw new AgentExchangeError("transport_failed");
}

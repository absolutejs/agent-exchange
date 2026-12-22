import { expect, test } from "bun:test";
import { approveAndLease, exchangeFixture, requestInput } from "./fixture";
import {
  createAgentExchangeReceiver,
  type AgentExchangeReceipt,
  type ExchangeLedger,
} from "../src";

async function send(f: Awaited<ReturnType<typeof exchangeFixture>>) {
  const { exchange } = await f.sender.request(requestInput());
  const { leaseId } = await approveAndLease(f.agency, exchange);
  return f.sender.execute({ exchangeId: exchange.exchangeId, leaseId });
}
test("conflicting evidence is fenced and a missing reference survives Agency replay", async () => {
  const f = await exchangeFixture({
    sink: { submit: () => ({ status: "submitted" }) },
  });
  const first = await send(f);
  expect(first.receipt).not.toHaveProperty("reference");
  const lease = await f.agency.issueLease(f.deliveries[0]!.request.actionId);
  expect(
    (
      await f.sender.execute({
        leaseId: lease.leaseId,
        exchangeId: first.receipt.exchangeId,
      })
    ).receipt,
  ).toEqual(first.receipt);
  const bad = await exchangeFixture({
    wrapStore: (s) => ({
      ...s,
      saveReceipt: async (r) => {
        await s.saveReceipt({ ...r, digest: "a".repeat(64) });
        return false;
      },
    }),
  });
  await expect(send(bad)).rejects.toThrow();
  expect((await bad.agency.inspect()).pending).toHaveLength(1);
});
test("prepared scope and consent remain current at dispatch", async () => {
  const f = await exchangeFixture();
  await send(f);
  const delivery = f.deliveries[0]!;
  for (const mode of ["expired", "revoked", "changed", "missing", "ok"]) {
    let sent = 0,
      time = Date.now(),
      revoked = false;
    const ledger: ExchangeLedger<AgentExchangeReceipt> = {
      durable: true,
      async execute({ approval }, run) {
        expect(approval.tenant).toBe("tenant");
        expect(approval.account).toBe("caller");
        if (mode === "expired") time += 10;
        if (mode === "revoked") revoked = true;
        return run("key");
      },
    };
    const receiver = createAgentExchangeReceiver({
      now: () => time,
      ledger,
      guard: {
        callerId: "caller",
        tenantId: "tenant",
        projectReference: "omit",
        authorize: async () => {
          if (revoked || mode === "missing") throw Error("private");
          return {
            prepared:
              mode === "changed"
                ? { ...delivery.request, purpose: "different" }
                : delivery.request,
            authorizationId: "approved",
            expiresAt: delivery.request.expiresAt,
          };
        },
      },
      e2ee: f.e2ee,
      consent: {
        assertAllows: () => ({ consentId: "pair", expiresAt: time + 5 }),
      },
      sink: {
        submit: () => {
          sent++;
          return { status: "submitted", reference: "internal" };
        },
      },
    });
    if (mode === "ok")
      expect(await receiver.receive(delivery)).not.toHaveProperty("reference");
    else
      await expect(receiver.receive(delivery)).rejects.toMatchObject({
        code: "consent_failed",
      });
    expect(sent).toBe(mode === "ok" ? 1 : 0);
  }
});
test("source and transport independently require current approval", async () => {
  let prepared: import("../src").AgentExchangeRequest;
  const steps: string[] = [];
  const f = await exchangeFixture({
    guard: {
      tenantId: "t",
      callerId: "c",
      projectReference: "omit",
      authorize: async ({ step }) => {
        steps.push(step);
        if (step === "transport") throw Error("private");
        return {
          prepared,
          authorizationId: "one",
          expiresAt: prepared.expiresAt,
        };
      },
    },
  });
  prepared = (await f.sender.request(requestInput())).exchange;
  const { leaseId } = await approveAndLease(f.agency, prepared);
  await expect(
    f.sender.execute({ leaseId, exchangeId: prepared.exchangeId }),
  ).rejects.toMatchObject({ code: "consent_failed" });
  expect(steps).toEqual(["source", "transport"]);
  expect(f.deliveries).toHaveLength(0);
});

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import type { HealthCheckDefinition } from "@absolutejs/health";
import {
  AgentExchangeError,
  createAgentExchangeSender,
  createMemoryAgentExchangeStore,
  type SensitiveValueSink,
  type SensitiveValueSource,
} from "../src";
import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
  type AgentExchangeHealthCheckName,
} from "../src/health";
import {
  recordAgentExchangeFailure,
  recordAgentExchangeProblem,
  recordAgentExchangeSuccess,
  watchAgentExchangeCalls,
} from "../src/healthLog";
import {
  CODE,
  approveAndLease,
  exchangeFixture,
  requestInput,
} from "./fixture";

beforeEach(() => clearAgentExchangeHealthLog());
afterEach(() => clearAgentExchangeHealthLog());

const ALL: readonly AgentExchangeHealthCheckName[] = [
  "agent_exchange_store",
  "agent_exchange_agency",
  "agent_exchange_source",
  "agent_exchange_keys",
  "agent_exchange_seal",
  "agent_exchange_delivery",
  "agent_exchange_messaging",
  "agent_exchange_approval",
  "agent_exchange_consent",
  "agent_exchange_open",
  "agent_exchange_replay",
  "agent_exchange_sink",
  "agent_exchange_mandates",
  "agent_exchange_broker",
  "agent_exchange_oauth",
  "agent_exchange_permissions",
  "agent_exchange_relay",
  "agent_exchange_leaks",
];

const run = async (
  checks: readonly HealthCheckDefinition[],
  name: AgentExchangeHealthCheckName,
) => {
  const check = checks.find((candidate) => candidate.name === name);
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

/* Past the startup grace, so verdicts show as they are. */
const settled = () => createAgentExchangeHealthChecks({ graceMs: 0 });

const exchangeOnce = async (
  fixture: Awaited<ReturnType<typeof exchangeFixture>>,
  idempotencyKey?: string,
) => {
  const requested = await fixture.sender.request(
    requestInput(idempotencyKey === undefined ? {} : { idempotencyKey }),
  );
  const lease = await approveAndLease(fixture.agency, requested.exchange);
  return fixture.sender.execute({
    exchangeId: requested.exchange.exchangeId,
    leaseId: lease.leaseId,
  });
};

describe("agent exchange health checks", () => {
  test("are described, for the team, and pass while nothing has happened", async () => {
    const checks = settled();
    expect(checks.map((check) => check.name)).toEqual([...ALL]);
    for (const check of checks) {
      expect(check.describe).toMatchObject({
        audience: "team",
        source: "@absolutejs/agent-exchange",
      });
      expect(check.describe?.title.length).toBeGreaterThan(0);
      expect((await check.check()).status).toBe("pass");
    }
  });

  test("a whole exchange is recorded as working, and a denied action is not Agency failing", async () => {
    const fixture = await exchangeFixture();
    const requested = await fixture.sender.request(requestInput());
    await expect(
      fixture.sender.issueLease(requested.exchange.exchangeId),
    ).rejects.toThrow("Action denied");
    const lease = await approveAndLease(fixture.agency, requested.exchange);
    await fixture.sender.execute({
      exchangeId: requested.exchange.exchangeId,
      leaseId: lease.leaseId,
    });

    const checks = settled();
    for (const name of [
      "agent_exchange_store",
      "agent_exchange_agency",
      "agent_exchange_source",
      "agent_exchange_keys",
      "agent_exchange_seal",
      "agent_exchange_delivery",
      "agent_exchange_consent",
      "agent_exchange_open",
      "agent_exchange_replay",
      "agent_exchange_sink",
    ] as const) {
      const result = await run(checks, name);
      expect(result.status).toBe("pass");
      expect(Number(result.observed?.successes)).toBeGreaterThan(0);
    }
    expect((await run(checks, "agent_exchange_agency")).observed).toMatchObject(
      { failures: 0 },
    );
  });

  test("a source that throws warns once and fails three times in a row", async () => {
    const source: SensitiveValueSource = {
      read: () => {
        throw new Error("vault unavailable");
      },
    };
    const fixture = await exchangeFixture({ source });
    await expect(exchangeOnce(fixture)).rejects.toThrow(
      "Sensitive value retrieval failed",
    );
    const checks = settled();
    expect(await run(checks, "agent_exchange_source")).toMatchObject({
      message: "Reading the secret source failed 1 time in the last 15 min",
      status: "warn",
    });
    await expect(exchangeOnce(fixture)).rejects.toThrow();
    await expect(exchangeOnce(fixture)).rejects.toThrow();
    expect(await run(checks, "agent_exchange_source")).toMatchObject({
      message: "Reading the secret source failed 3 times in a row",
      status: "fail",
    });
  });

  test("a source returning a value the exchange can't use is a failure", async () => {
    const source: SensitiveValueSource = {
      read: () => ({
        bytes: new Uint8Array(0),
        evidence: {
          matchedAt: Date.now(),
          messageId: "m",
          parserId: "p",
          provider: "gmail",
        },
      }),
    };
    const fixture = await exchangeFixture({ source });
    await expect(exchangeOnce(fixture)).rejects.toThrow();
    expect(await run(settled(), "agent_exchange_source")).toMatchObject({
      message:
        "Reading the secret source failed 1 time in the last 15 min: it returns values the exchange can't use",
      status: "warn",
    });
  });

  test("a store with missing tables fails at once", async () => {
    const store = createMemoryAgentExchangeStore();
    const fixture = await exchangeFixture();
    const broken = {
      ...store,
      getByActionId: () =>
        Promise.reject(
          Object.assign(new Error('relation "exchanges" does not exist'), {
            code: "42P01",
          }),
        ),
    };
    const sender = createAgentExchangeSender({
      guard: "synthetic",
      agency: fixture.agency,
      e2ee: fixture.e2ee,
      keyDirectory: {
        resolve: () => ({ keyId: "k", publicKey: new Uint8Array(1) }),
      },
      source: {
        read: () => ({
          bytes: new Uint8Array(1),
          evidence: {
            matchedAt: 0,
            messageId: "m",
            parserId: "p",
            provider: "gmail",
          },
        }),
      },
      store: broken,
      transport: { deliver: () => Promise.reject(new Error("unused")) },
    });
    await expect(sender.request(requestInput())).rejects.toThrow();
    expect(await run(settled(), "agent_exchange_store")).toMatchObject({
      message:
        "The exchange store failed: its tables are missing or out of date",
      status: "fail",
    });
  });

  test("consent saying no is an answer; an unreachable consent store counts", async () => {
    const refusing = await exchangeFixture({
      consent: {
        assertAllows: () => {
          throw new Error("not paired");
        },
      },
    });
    await expect(exchangeOnce(refusing)).rejects.toThrow(
      "Recipient consent did not authorize this exchange.",
    );
    const checks = settled();
    expect((await run(checks, "agent_exchange_consent")).status).toBe("pass");
    // The recipient declining is not the delivery failing.
    expect(await run(checks, "agent_exchange_delivery")).toMatchObject({
      observed: { failures: 0 },
      status: "pass",
    });

    clearAgentExchangeHealthLog();
    const unreachable = await exchangeFixture({
      consent: {
        assertAllows: () => {
          throw Object.assign(new Error("connect ECONNREFUSED 10.0.0.5:5432"), {
            code: "ECONNREFUSED",
          });
        },
      },
    });
    await expect(exchangeOnce(unreachable)).rejects.toThrow();
    expect(await run(settled(), "agent_exchange_consent")).toMatchObject({
      message:
        "Checking consent failed 1 time in the last 15 min: it can't be reached",
      status: "warn",
    });
  });

  test("a replay the store catches is the store working", async () => {
    const fixture = await exchangeFixture();
    await exchangeOnce(fixture);
    const [delivery] = fixture.deliveries;
    if (!delivery) throw new Error("no delivery");
    await expect(fixture.receiver.receive(delivery)).resolves.toMatchObject({
      status: "submitted",
    });
    expect(await run(settled(), "agent_exchange_replay")).toMatchObject({
      observed: { failures: 0 },
      status: "pass",
    });
  });

  test("a secret in a sink result fails the leak check at once, even in the startup grace", async () => {
    const sink: SensitiveValueSink = {
      submit: () => ({ reference: `ref-${CODE}`, status: "submitted" }),
    };
    const fixture = await exchangeFixture({ sink });
    await expect(exchangeOnce(fixture)).rejects.toThrow();
    const graced = createAgentExchangeHealthChecks();
    const result = await run(graced, "agent_exchange_leaks");
    expect(result).toMatchObject({
      message:
        "A protected value reached the sink result 1 time in the last 15 min; the exchange was stopped",
      observed: { caught: 1, surfaces: ["sink result"] },
      status: "fail",
    });
    expect(JSON.stringify(result)).not.toContain(CODE);
  });

  test("a failing check passes as starting during the grace, saying what it would be", async () => {
    for (let index = 0; index < 3; index += 1)
      recordAgentExchangeProblem("keys", "resolve", "down");
    const result = await run(
      createAgentExchangeHealthChecks(),
      "agent_exchange_keys",
    );
    expect(result).toMatchObject({
      message:
        "Starting: Resolving recipient keys failed 3 times in a row: it can't be reached",
      observed: { wouldBe: "fail" },
      status: "pass",
    });
  });

  test("one envelope that doesn't open is quiet; failing in a row is not", async () => {
    recordAgentExchangeProblem("open", "open", "error");
    const checks = settled();
    expect((await run(checks, "agent_exchange_open")).status).toBe("pass");
    recordAgentExchangeProblem("open", "open", "error");
    recordAgentExchangeProblem("open", "open", "error");
    expect((await run(checks, "agent_exchange_open")).status).toBe("fail");
  });

  test("a success between failures breaks the row; half failing is broken", async () => {
    const at = Date.now();
    recordAgentExchangeProblem("sink", "submit", "timeout", at);
    recordAgentExchangeProblem("sink", "submit", "timeout", at + 1);
    recordAgentExchangeSuccess("sink", "submit", at + 2);
    recordAgentExchangeProblem("sink", "submit", "timeout", at + 3);
    recordAgentExchangeProblem("sink", "submit", "timeout", at + 4);
    const checks = settled();
    expect(await run(checks, "agent_exchange_sink")).toMatchObject({
      message:
        "The sink failed 4 times in the last 15 min: it doesn't answer in time",
      status: "fail",
    });
    clearAgentExchangeHealthLog();
    recordAgentExchangeProblem("sink", "submit", "timeout", at);
    recordAgentExchangeSuccess("sink", "submit", at + 1);
    expect((await run(checks, "agent_exchange_sink")).status).toBe("warn");
  });

  test("failures older than the window are forgotten", async () => {
    const at = Date.now() - 20 * 60_000;
    for (let index = 0; index < 3; index += 1)
      recordAgentExchangeProblem("store", "save", "down", at + index);
    expect((await run(settled(), "agent_exchange_store")).status).toBe("pass");
  });

  test("a forged mandate is an answer; an unreachable verifier counts", async () => {
    const verifier = {
      verify: (input: { forged: boolean }) =>
        input.forged
          ? Promise.reject(new Error("signature does not verify"))
          : Promise.reject(
              Object.assign(new Error("jwks fetch failed"), { status: 503 }),
            ),
    };
    const watched = watchAgentExchangeCalls("mandates", verifier, {
      infrastructureOnly: true,
      prefix: "verifier.",
    });
    await expect(watched.verify({ forged: true })).rejects.toThrow();
    expect((await run(settled(), "agent_exchange_mandates")).status).toBe(
      "pass",
    );
    await expect(watched.verify({ forged: false })).rejects.toThrow();
    expect(await run(settled(), "agent_exchange_mandates")).toMatchObject({
      observed: { failing: ["verifier.verify"] },
      status: "warn",
    });
  });

  test("frozen dependencies keep working when watched", async () => {
    const store = Object.freeze({
      load: () => Promise.resolve("value"),
    });
    const watched = watchAgentExchangeCalls("store", store);
    expect(await watched.load()).toBe("value");
    expect(watchAgentExchangeCalls("store", watched)).toBe(watched);
    expect(
      (await run(settled(), "agent_exchange_store")).observed,
    ).toMatchObject({ successes: 1 });
  });

  test("leaves out excluded checks and applies describe overrides", () => {
    const checks = createAgentExchangeHealthChecks({
      describe: {
        agent_exchange_delivery: { audience: "public", title: "Sending" },
      },
      exclude: ["agent_exchange_mandates", "agent_exchange_leaks"],
      group: "Agents",
    });
    expect(checks.map((check) => check.name)).not.toContain(
      "agent_exchange_mandates",
    );
    expect(checks.map((check) => check.name)).not.toContain(
      "agent_exchange_leaks",
    );
    expect(
      checks.find((check) => check.name === "agent_exchange_delivery")
        ?.describe,
    ).toMatchObject({ audience: "public", group: "Agents", title: "Sending" });
  });

  test("messages never carry a secret or a request", async () => {
    const fixture = await exchangeFixture({
      source: {
        read: () => {
          throw new AgentExchangeError("source_failed");
        },
      },
    });
    await expect(exchangeOnce(fixture, "idem-1")).rejects.toThrow();
    const results = await Promise.all(settled().map((check) => check.check()));
    const text = JSON.stringify(results);
    expect(text).not.toContain(CODE);
    expect(text).not.toContain("user-requester");
  });

  test("one expired credential warns; it fails only when they keep coming", async () => {
    recordAgentExchangeProblem("broker", "credentials.resolve", "expired");
    const checks = settled();
    expect(await run(checks, "agent_exchange_broker")).toMatchObject({
      message:
        "The token broker failed 1 time in the last 15 min: the credentials it hands out have expired",
      status: "warn",
    });
    recordAgentExchangeProblem("broker", "credentials.resolve", "expired");
    recordAgentExchangeProblem("broker", "credentials.resolve", "expired");
    expect((await run(checks, "agent_exchange_broker")).status).toBe("fail");
  });

  test("a stale OAuth code is quiet; a refused client fails at once", async () => {
    recordAgentExchangeProblem("oauth", "token", "rejected");
    const checks = settled();
    expect((await run(checks, "agent_exchange_oauth")).status).toBe("pass");
    recordAgentExchangeProblem("oauth", "par", "credentials");
    expect(await run(checks, "agent_exchange_oauth")).toMatchObject({
      message: "The OAuth handoff failed: it refuses the app's credentials",
      status: "fail",
    });
  });

  test("providers record through the recorders exported from /health", async () => {
    const health = await import("../src/health");
    await health.recordAgentExchangeCall("relay", "store.claim", () =>
      Promise.resolve(true),
    );
    expect(await run(settled(), "agent_exchange_relay")).toMatchObject({
      observed: { successes: 1 },
      status: "pass",
    });
  });

  test("a database that refuses the login fails at once", async () => {
    for (const refused of [
      Object.assign(new Error("password authentication failed for user app"), {
        code: "28P01",
      }),
      new Error('password authentication failed for user "app"'),
    ]) {
      clearAgentExchangeHealthLog();
      recordAgentExchangeFailure("store", "receipts.save", refused);
      expect(await run(settled(), "agent_exchange_store")).toMatchObject({
        message: "The exchange store failed: it refuses the app's credentials",
        status: "fail",
      });
    }
  });

  test("a source that finds nothing is quiet until it keeps happening", async () => {
    const empty = () =>
      recordAgentExchangeFailure(
        "source",
        "read",
        new AgentExchangeError("source_failed", {
          cause: { code: "no_value" },
        }),
      );
    empty();
    const checks = settled();
    expect((await run(checks, "agent_exchange_source")).status).toBe("pass");
    empty();
    empty();
    expect(await run(checks, "agent_exchange_source")).toMatchObject({
      message: expect.stringContaining("it keeps finding nothing to read"),
      status: "fail",
    });
  });

  test("a source's refused login, through its causes, fails at once", async () => {
    for (const cause of [
      { cause: { name: "Error", status: 401 }, code: "lookup_failed" },
      { cause: { code: "AUTHENTICATIONFAILED" }, code: "lookup_failed" },
    ]) {
      clearAgentExchangeHealthLog();
      recordAgentExchangeFailure(
        "source",
        "read",
        new AgentExchangeError("source_failed", { cause }),
      );
      expect(await run(settled(), "agent_exchange_source")).toMatchObject({
        message:
          "Reading the secret source failed: it refuses the app's credentials",
        status: "fail",
      });
    }
  });

  test("a package's own kind decides, through causes, and the message never shows", async () => {
    const { agentExchangeFailure } = await import("../src/health");
    recordAgentExchangeFailure(
      "oauth",
      "session-store.load",
      new Error("OAuth session store failed", {
        cause: agentExchangeFailure("credentials", "key 7 can't decrypt"),
      }),
    );
    const result = await run(settled(), "agent_exchange_oauth");
    expect(result).toMatchObject({
      message: expect.stringContaining("refuses the app's credentials"),
      status: "fail",
    });
    expect(JSON.stringify(result)).not.toContain("key 7");
  });

  test("a kind that isn't one is ignored", async () => {
    recordAgentExchangeFailure(
      "store",
      "save",
      Object.assign(new Error("x"), { agentExchangeFailure: "nonsense" }),
    );
    expect((await run(settled(), "agent_exchange_store")).status).toBe("warn");
  });

  test("Redis refusing the password fails at once; out of memory warns as full", async () => {
    recordAgentExchangeFailure(
      "mandates",
      "store.consume",
      new Error(
        "WRONGPASS invalid username-password pair or user is disabled.",
      ),
    );
    expect(await run(settled(), "agent_exchange_mandates")).toMatchObject({
      message: expect.stringContaining("refuses the app's credentials"),
      status: "fail",
    });
    clearAgentExchangeHealthLog();
    recordAgentExchangeFailure(
      "replay",
      "claim",
      new Error("OOM command not allowed when used memory > 'maxmemory'."),
    );
    expect(await run(settled(), "agent_exchange_replay")).toMatchObject({
      observed: { failures: 1 },
      status: "warn",
    });
  });

  test("secure messaging has its own check", async () => {
    recordAgentExchangeProblem("messaging", "receipts.save", "down");
    expect(await run(settled(), "agent_exchange_messaging")).toMatchObject({
      message: expect.stringContaining("Secure messaging for exchanges failed"),
      status: "warn",
    });
  });

  test("consent that says yes with a grant that can't be one is consent failing", async () => {
    const broken = await exchangeFixture({
      consent: {
        assertAllows: () => ({
          consentId: " ",
          expiresAt: Date.now() + 60_000,
        }),
      },
    });
    await expect(exchangeOnce(broken)).rejects.toThrow(
      "Recipient consent did not authorize this exchange.",
    );
    expect(await run(settled(), "agent_exchange_consent")).toMatchObject({
      message: expect.stringContaining("Checking consent failed"),
      status: "warn",
    });
  });

  test("a store that refuses a receipt and holds none is the store failing", async () => {
    const fixture = await exchangeFixture({
      wrapStore: (store) => ({
        ...store,
        getReceiptDigest: async () => undefined,
        saveReceipt: async () => false,
      }),
    });
    await expect(exchangeOnce(fixture)).rejects.toThrow();
    expect(await run(settled(), "agent_exchange_store")).toMatchObject({
      observed: { failing: ["saveReceipt"] },
      status: "warn",
    });
  });

  test("a person with no passkey to begin with is an answer, not the provider failing", async () => {
    const fixture = await exchangeFixture({
      approvalProvider: {
        begin: () => {
          throw new Error("no passkey registered for this person");
        },
        verify: () => {
          throw new Error("unreachable");
        },
      },
    });
    const requested = await fixture.sender.request(
      requestInput({
        assurance: {
          approval: "webauthn-verifier-bound",
          credential: "sender-constrained",
          execution: "purpose-bound",
        },
      }),
    );
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(
        fixture.sender.beginApproval(requested.exchange.exchangeId),
      ).rejects.toThrow();
    expect((await run(settled(), "agent_exchange_approval")).status).toBe(
      "pass",
    );
  });
});

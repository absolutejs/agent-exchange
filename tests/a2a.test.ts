import { describe, expect, test } from "bun:test";
import {
  AGENT_EXCHANGE_REQUEST_MEDIA_TYPE,
  ABSOLUTE_AGENT_EXCHANGE_EXTENSION,
  parseA2aAgentExchangeReference,
  toA2aAgentExchangeMessage,
  withAgentExchangeExtension,
} from "../src/a2a";
import { exchangeFixture, requestInput } from "./fixture";

describe("A2A Agent Exchange extension", () => {
  test("puts only an opaque safe reference in task history", async () => {
    const fixture = await exchangeFixture();
    const requested = await fixture.sender.request(requestInput());
    const message = toA2aAgentExchangeMessage(requested.exchange);
    const serialized = JSON.stringify(message);

    expect(message.extensions).toEqual([ABSOLUTE_AGENT_EXCHANGE_EXTENSION]);
    expect(message.parts[0]).toMatchObject({
      mediaType: AGENT_EXCHANGE_REQUEST_MEDIA_TYPE,
    });
    expect(serialized).not.toContain("account_01K4Y1");
    expect(serialized).not.toContain("challenge_01K4Y2");
    expect(serialized).not.toContain("envelope");
    expect(parseA2aAgentExchangeReference(message)).toMatchObject({
      exchangeId: requested.exchange.exchangeId,
      processingMode: "tool-confined",
    });
  });

  test("rejects extra payload fields such as a secret", async () => {
    const fixture = await exchangeFixture();
    const requested = await fixture.sender.request(requestInput());
    const message = toA2aAgentExchangeMessage(requested.exchange);
    const part = message.parts[0]!;
    if (
      !("data" in part) ||
      typeof part.data !== "object" ||
      part.data === null
    ) {
      throw new Error("test fixture did not produce a data part");
    }
    const data = part.data as Record<string, unknown>;

    expect(() =>
      parseA2aAgentExchangeReference({
        ...message,
        parts: [{ ...part, data: { ...data, secret: "forbidden" } }],
      }),
    ).toThrow();
  });

  test("rejects references outside an explicitly activated extension context", async () => {
    const fixture = await exchangeFixture();
    const requested = await fixture.sender.request(requestInput());
    const message = toA2aAgentExchangeMessage(requested.exchange);

    expect(() =>
      parseA2aAgentExchangeReference({ ...message, extensions: [] }),
    ).toThrow();
    expect(() =>
      parseA2aAgentExchangeReference({
        ...message,
        contextId: "another-exchange",
      }),
    ).toThrow();
    expect(() =>
      parseA2aAgentExchangeReference({ ...message, metadata: {} }),
    ).toThrow();
  });

  test("advertises the extension exactly once", () => {
    const card = withAgentExchangeExtension({
      capabilities: { extensions: [] },
      defaultInputModes: ["application/json"],
      defaultOutputModes: ["application/json"],
      description: "Recipient agent",
      name: "recipient",
      skills: [],
      supportedInterfaces: [
        {
          protocolBinding: "JSONRPC",
          protocolVersion: "1.0",
          url: "https://agent.example/a2a",
        },
      ],
      version: "0.1.0",
    });
    const twice = withAgentExchangeExtension(card);

    expect(
      twice.capabilities.extensions?.filter(
        (extension) => extension.uri === ABSOLUTE_AGENT_EXCHANGE_EXTENSION,
      ),
    ).toHaveLength(1);
  });
});

test("A2A 0.5 binds delivery to the exact opaque exchange reference", async () => {
  const { createA2aClient } = await import("@absolutejs/a2a");
  const fixture = await exchangeFixture();
  const { exchange } = await fixture.sender.request(requestInput());
  const message = toA2aAgentExchangeMessage(exchange);
  let sent = 0;
  const client = createA2aClient({
    agentCard: {
      name: "Agent",
      description: "Test",
      version: "1",
      capabilities: {},
      defaultInputModes: [],
      defaultOutputModes: [],
      skills: [],
      supportedInterfaces: [
        {
          protocolBinding: "JSONRPC",
          protocolVersion: "1.0",
          url: "https://agent.test/a2a",
        },
      ],
    },
    allowedOrigins: ["https://agent.test"],
    scope: { tenantId: "tenant", callerId: "sender" },
    execution: {
      classify: () => "side-effect",
      authorizeWrite: async (operation) => {
        expect(operation.params).toEqual({
          message: JSON.parse(JSON.stringify(message)),
        });
        return {
          approval: {
            tenant: "tenant",
            account: "sender",
            authorizationId: "test",
            businessKey: exchange.exchangeId,
            expiresAt: Date.now() + 60000,
          },
          ledger: { durable: true, execute: (_, run) => run("fixture-key") },
        };
      },
    },
    fetch: async (_, init) => {
      sent++;
      expect(new Headers(init?.headers).get("idempotency-key")).toBe(
        "fixture-key",
      );
      const request = JSON.parse(String(init?.body));
      expect(
        parseA2aAgentExchangeReference(request.params.message).exchangeId,
      ).toBe(exchange.exchangeId);
      return Response.json({
        id: request.id,
        jsonrpc: "2.0",
        result: { message: request.params.message },
      });
    },
  });
  await client.sendMessage({ message });
  expect(sent).toBe(1);
});

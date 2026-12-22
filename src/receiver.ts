import { canonicalJson } from "@absolutejs/agency";
import { agentExchangeContext } from "./context";
import { AgentExchangeError } from "./errors";
import {
  recordAgentExchangeSuccess,
  recordAgentExchangeCall,
  recordAgentExchangeProblem,
  watchAgentExchangeCalls,
} from "./healthLog";
import { assertNoSensitiveValue } from "./leakage";
import {
  authorizeExchange,
  createExchangeDispatch,
  exchangeRequestDigest,
  projectExchangeReference,
  validateExchangeReceipt,
} from "./dispatch";
import type {
  AgentExchangeReceiver,
  AgentExchangeReceiverOptions,
  AgentExchangeReceipt,
} from "./types";
import {
  DEFAULT_EXCHANGE_MAX_TTL_MS,
  DEFAULT_MAX_SECRET_BYTES,
  validateAgentExchangeRequest,
  validatePositiveLimit,
  validateSensitiveValue,
} from "./validation";

export function createAgentExchangeReceiver(
  options: AgentExchangeReceiverOptions,
): AgentExchangeReceiver {
  const { guard, e2ee, sink } = options;
  const now = options.now ?? Date.now;
  const maxTtlMs = options.maxTtlMs ?? DEFAULT_EXCHANGE_MAX_TTL_MS,
    maxSecretBytes = options.maxSecretBytes ?? DEFAULT_MAX_SECRET_BYTES;
  validatePositiveLimit(maxTtlMs);
  validatePositiveLimit(maxSecretBytes);
  const consent = watchAgentExchangeCalls("consent", options.consent, {
    infrastructureOnly: true,
  });
  const dispatch = createExchangeDispatch<AgentExchangeReceipt>(
    options,
    "receiver",
  );
  return {
    async receive(original) {
      if (
        !(original.envelope instanceof Uint8Array) ||
        original.envelope.length > 1048576
      )
        throw new AgentExchangeError("invalid_request");
      const { request, envelope, recipientKeyId, authenticatedContext } =
        structuredClone(original);
      validateAgentExchangeRequest(request, {
        allowInsecureLocalhost: options.allowInsecureLocalhost ?? false,
        maxTtlMs,
        now: now(),
      });
      const expectedContext = await agentExchangeContext(request);
      if (
        canonicalJson(authenticatedContext) !== canonicalJson(expectedContext)
      )
        throw new AgentExchangeError("invalid_request");
      const grant = await authorizeExchange(guard, request, "receive", now);
      async function permitted() {
        try {
          const current = structuredClone(
            await consent.assertAllows(structuredClone(request)),
          );
          if (
            typeof current?.consentId !== "string" ||
            !current.consentId.trim() ||
            current.consentId.length > 512 ||
            !Number.isSafeInteger(current.expiresAt) ||
            current.expiresAt <= now()
          ) {
            recordAgentExchangeProblem("consent", "assertAllows", "invalid");
            throw Error();
          }
          return current;
        } catch {
          throw new AgentExchangeError("consent_failed");
        }
      }
      const first = await permitted();
      const requestDigest = await exchangeRequestDigest(request);
      const binding = canonicalJson([
        recipientKeyId,
        Array.from(
          new Uint8Array(
            await crypto.subtle.digest("SHA-256", new Uint8Array(envelope)),
          ),
        ),
      ]);
      try {
        const receipt = await dispatch(
          request,
          grant,
          async (dispatchKey) => {
            let plaintext: Uint8Array | undefined;
            let originalBytes: Uint8Array | undefined;
            try {
              try {
                plaintext = await recordAgentExchangeCall("open", "open", () =>
                  e2ee.open({
                    envelope,
                    expectedContext,
                    recipientKeyHandle: recipientKeyId,
                  }),
                );
                validateSensitiveValue(
                  { bytes: plaintext },
                  request,
                  maxSecretBytes,
                );
                originalBytes = new Uint8Array(plaintext);
              } catch {
                throw new AgentExchangeError("open_failed");
              }
              const current = await permitted();
              await authorizeExchange(guard, request, "sink", now, grant);
              if (
                current.consentId !== first.consentId ||
                Math.min(
                  first.expiresAt,
                  current.expiresAt,
                  request.expiresAt,
                ) <= now()
              )
                throw new AgentExchangeError("consent_failed");
              const submitted = plaintext;
              let result;
              try {
                result = structuredClone(
                  await recordAgentExchangeCall(
                    "sink",
                    "submit",
                    () =>
                      sink.submit({
                        dispatchKey,
                        plaintext: submitted,
                        request: structuredClone(request),
                      }),
                    (answer) =>
                      answer.status === "submitted" &&
                      (answer.reference === undefined ||
                        answer.reference.trim().length > 0),
                  ),
                );
              } catch {
                throw new AgentExchangeError("sink_failed");
              }
              assertNoSensitiveValue(result, originalBytes, "sink result");
              if (result.status !== "submitted")
                throw new AgentExchangeError("sink_failed");
              const saved: AgentExchangeReceipt = {
                requestDigest,
                assurance: request.assurance,
                completedAt: now(),
                consentId: first.consentId,
                exchangeId: request.exchangeId,
                maximumUses: 1,
                modelObservedSecret: false,
                processingMode: "tool-confined",
                ...projectExchangeReference(guard, request, result.reference),
                status: "submitted",
              };
              assertNoSensitiveValue(saved, originalBytes, "receipt");
              validateExchangeReceipt(saved, request, requestDigest, now());
              return saved;
            } finally {
              originalBytes?.fill(0);
              plaintext?.fill(0);
            }
          },
          binding,
        );
        validateExchangeReceipt(receipt, request, requestDigest, now());
        if (receipt.consentId !== first.consentId)
          throw new AgentExchangeError("consent_failed");
        recordAgentExchangeSuccess("replay", "execute");
        return structuredClone(receipt);
      } catch (error) {
        if (error instanceof AgentExchangeError) throw error;
        recordAgentExchangeProblem("replay", "execute", "invalid");
        throw new AgentExchangeError("replay_check_failed");
      }
    },
  };
}

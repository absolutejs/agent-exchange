import {
  authorizeExchange,
  checkExchangeGuard,
  exchangeRequestDigest,
  validateExchangeReceipt,
  projectExchangeReference,
} from "./dispatch";
import {
  canonicalJson,
  digest,
  type ActionRequestInput,
} from "@absolutejs/agency";
import { AgentExchangeError } from "./errors";
import {
  recordAgentExchangeCall,
  recordAgentExchangeProblem,
  watchAgentExchangeCalls,
} from "./healthLog";
import { assertNoSensitiveValue } from "./leakage";
import {
  agentExchangeApprovalChallenge,
  agentExchangeContext,
} from "./context";
import type {
  AgentExchangeReceipt,
  AgentExchangeRequest,
  AgentExchangeRequestInput,
  AgentExchangeSender,
  AgentExchangeSenderOptions,
  AgentExchangeWebAuthnApprovalEvidence,
} from "./types";
import {
  DEFAULT_BLOCKED_RISKS,
  DEFAULT_EXCHANGE_MAX_TTL_MS,
  DEFAULT_MAX_SECRET_BYTES,
  validateAgentExchangeInput,
  validatePositiveLimit,
  validateSensitiveValue,
} from "./validation";

const safeRequestInput = (
  input: AgentExchangeRequestInput | AgentExchangeRequest,
  nonce: string,
) => ({
  assurance: input.assurance,
  expiresAt: input.expiresAt,
  maximumUses: 1 as const,
  ...(input.mandateId === undefined ? {} : { mandateId: input.mandateId }),
  nonce,
  processingMode: input.processingMode ?? "tool-confined",
  purpose: input.purpose,
  recipient: input.recipient,
  requester: input.requester,
  resource: input.resource,
  risk: input.risk,
  secretKind: input.secretKind,
});

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const validRpIdForOrigin = (rpId: string, origin: string) => {
  try {
    const hostname = new URL(origin).hostname.toLowerCase();
    const expected = rpId.toLowerCase();
    return (
      expected.length > 0 &&
      (hostname === expected || hostname.endsWith(`.${expected}`))
    );
  } catch {
    return false;
  }
};

const approvalEvidenceFrom = (
  value: unknown,
): AgentExchangeWebAuthnApprovalEvidence | undefined => {
  if (!isRecord(value)) return undefined;
  const evidence = value.agentExchangeWebAuthn;
  if (!isRecord(evidence)) return undefined;
  if (
    typeof evidence.challenge !== "string" ||
    typeof evidence.credentialIdHash !== "string" ||
    typeof evidence.requestDigest !== "string" ||
    typeof evidence.rpId !== "string" ||
    typeof evidence.subject !== "string" ||
    evidence.userVerified !== true ||
    typeof evidence.verifiedAt !== "number" ||
    typeof evidence.verifierOrigin !== "string"
  ) {
    return undefined;
  }
  return evidence as AgentExchangeWebAuthnApprovalEvidence;
};

const agencyAction = (
  input: AgentExchangeRequestInput,
  nonce: string,
): ActionRequestInput & { idempotencyKey: string } => ({
  action: "agent_exchange.deliver",
  actor: {
    agentId: input.requester.agentId,
    delegationId: input.requester.delegationId,
    scopes: ["agent-exchange:request"],
    userId: input.requester.subject,
  },
  authorizationDetails: [
    {
      account_ref: input.resource.accountRef,
      actions: [input.resource.operation],
      locations: [input.resource.origin],
      purpose: input.purpose,
      type: "agent_exchange",
    },
  ],
  effects: ["read", "send", "external-network"],
  expiresAt: input.expiresAt,
  idempotencyKey: input.idempotencyKey,
  input: safeRequestInput(input, nonce),
  resource: {
    id: `${input.recipient.authority}#${input.recipient.subject}:${input.recipient.agentId}`,
    properties: {
      operation: input.resource.operation,
      origin: input.resource.origin,
      purpose: input.purpose,
      risk: input.risk,
    },
    type: "agent_exchange_recipient",
  },
});

const requestNonce = async (input: AgentExchangeRequestInput) =>
  `nonce_${await digest({
    agentId: input.requester.agentId,
    authority: input.requester.authority,
    idempotencyKey: input.idempotencyKey,
    subject: input.requester.subject,
  })}`;

const validReceipt = (
  receipt: AgentExchangeReceipt,
  request: AgentExchangeRequest,
): boolean =>
  canonicalJson(receipt.assurance) === canonicalJson(request.assurance) &&
  receipt.exchangeId === request.exchangeId &&
  receipt.maximumUses === 1 &&
  receipt.modelObservedSecret === false &&
  receipt.processingMode === "tool-confined" &&
  receipt.status === "submitted" &&
  Number.isSafeInteger(receipt.completedAt) &&
  receipt.completedAt >= request.createdAt &&
  receipt.consentId.trim().length > 0 &&
  (receipt.reference === undefined || receipt.reference.trim().length > 0);

/* Codes a recipient answers with when it decides "no": the delivery worked. */
const RECIPIENT_DECISIONS: ReadonlySet<string> = new Set([
  "consent_failed",
  "high_risk_denied",
  "invalid_request",
  "mandate_exhausted",
  "mandate_invalid",
  "mandate_revoked",
  "replay_detected",
]);

const recipientDecided = (error: unknown) =>
  error instanceof AgentExchangeError && RECIPIENT_DECISIONS.has(error.code);

/* Agency refusing (a kill switch, an expired lease, a denied action) is a
 * decision, and an exchange error thrown inside `execute` belongs to the
 * dependency that raised it. Neither is Agency failing. */
const notAgencyFault = (error: unknown) =>
  error instanceof AgentExchangeError ||
  (error instanceof Object && Reflect.get(error, "code") === "agency-refused");

const watchedSenderOptions = (
  unwatched: AgentExchangeSenderOptions,
): AgentExchangeSenderOptions => ({
  ...unwatched,
  agency: watchAgentExchangeCalls("agency", unwatched.agency, {
    skip: notAgencyFault,
  }),
  ...(unwatched.approvalProvider && {
    approvalProvider: watchAgentExchangeCalls(
      "approval",
      unwatched.approvalProvider,
      // A passkey the person cancels or fails is an answer, and so is a
      // person with no passkey to begin with.
      { infrastructureOnly: ["begin", "verify"] },
    ),
  }),
  e2ee: watchAgentExchangeCalls("seal", unwatched.e2ee),
  store: watchAgentExchangeCalls("store", unwatched.store),
});

const senderWith = (
  options: AgentExchangeSenderOptions,
): AgentExchangeSender => {
  checkExchangeGuard(options.guard);
  const now = options.now ?? Date.now;
  const maxTtlMs = options.maxTtlMs ?? DEFAULT_EXCHANGE_MAX_TTL_MS;
  const maxSecretBytes = options.maxSecretBytes ?? DEFAULT_MAX_SECRET_BYTES;
  const allowedProcessingModes = options.allowedProcessingModes ?? [
    "tool-confined",
  ];
  validatePositiveLimit(maxTtlMs);
  validatePositiveLimit(maxSecretBytes);

  const request = async (input: AgentExchangeRequestInput) => {
    input = structuredClone(input);
    if (
      typeof input.idempotencyKey !== "string" ||
      !input.idempotencyKey.trim()
    )
      throw new AgentExchangeError("invalid_request");
    const currentTime = now();
    validateAgentExchangeInput(input, {
      allowInsecureLocalhost: options.allowInsecureLocalhost ?? false,
      allowedProcessingModes,
      maxTtlMs,
      now: currentTime,
    });
    if (
      DEFAULT_BLOCKED_RISKS.has(input.risk) &&
      !(await options.allowHighRisk?.(input))
    ) {
      throw new AgentExchangeError("high_risk_denied");
    }

    const nonce = await requestNonce(input);
    const requested = await options.agency.request(agencyAction(input, nonce));
    const existing = await options.store.getByActionId(
      requested.action.actionId,
    );

    const { idempotencyKey: _hostKey, ...wire } = input;
    const exchange: AgentExchangeRequest = Object.freeze({
      ...wire,
      actionId: requested.action.actionId,
      createdAt: requested.action.createdAt,
      exchangeId: `xchg_${requested.action.actionId.slice(4)}`,
      maximumUses: 1,
      nonce,
      processingMode: input.processingMode ?? "tool-confined",
    });
    if (existing !== undefined) {
      if (canonicalJson(existing) !== canonicalJson(exchange))
        throw new AgentExchangeError("invalid_request");
      return Object.freeze({ decision: requested.decision, exchange });
    }
    if (!(await options.store.save(exchange))) {
      const concurrent = await options.store.getByActionId(exchange.actionId);
      if (
        concurrent === undefined ||
        canonicalJson(concurrent) !== canonicalJson(exchange)
      ) {
        throw new AgentExchangeError("invalid_request");
      }
      return Object.freeze({
        decision: requested.decision,
        exchange: concurrent,
      });
    }

    return Object.freeze({ decision: requested.decision, exchange });
  };

  const requiredWebAuthnEvidence = async (exchange: AgentExchangeRequest) => {
    if (exchange.assurance.approval !== "webauthn-verifier-bound") return;
    const approval = (await options.agency.inspect()).approvals.find(
      (candidate) => candidate.actionId === exchange.actionId,
    );
    const evidence = approvalEvidenceFrom(approval?.conditions);
    const challenge = await agentExchangeApprovalChallenge(exchange);
    if (
      evidence === undefined ||
      evidence.challenge !== challenge ||
      evidence.requestDigest !== challenge ||
      evidence.subject !== exchange.requester.subject ||
      evidence.verifierOrigin !== exchange.requester.authority ||
      !validRpIdForOrigin(evidence.rpId, evidence.verifierOrigin) ||
      !Number.isSafeInteger(evidence.verifiedAt) ||
      evidence.verifiedAt < exchange.createdAt ||
      evidence.verifiedAt > exchange.expiresAt
    ) {
      throw new AgentExchangeError("invalid_request");
    }
  };

  const beginApproval: AgentExchangeSender["beginApproval"] = async (
    exchangeId,
  ) => {
    const exchange = structuredClone(await options.store.get(exchangeId));
    if (
      exchange === undefined ||
      exchange.assurance.approval !== "webauthn-verifier-bound" ||
      options.approvalProvider === undefined
    ) {
      throw new AgentExchangeError("invalid_request");
    }
    const challenge = await agentExchangeApprovalChallenge(exchange);
    const begun = await options.approvalProvider.begin({
      challenge,
      request: exchange,
      subject: exchange.requester.subject,
      verifierOrigin: exchange.requester.authority,
    });
    if (begun.challenge !== challenge) {
      throw new AgentExchangeError("invalid_request");
    }
    return Object.freeze({ challenge, options: begun.options });
  };

  const approve: AgentExchangeSender["approve"] = async ({
    exchangeId,
    response,
  }) => {
    const exchange = structuredClone(await options.store.get(exchangeId));
    if (
      exchange === undefined ||
      exchange.assurance.approval !== "webauthn-verifier-bound" ||
      options.approvalProvider === undefined
    ) {
      throw new AgentExchangeError("invalid_request");
    }
    const challenge = await agentExchangeApprovalChallenge(exchange);
    let verified;
    try {
      verified = await options.approvalProvider.verify({
        challenge,
        request: exchange,
        response,
        subject: exchange.requester.subject,
        verifierOrigin: exchange.requester.authority,
      });
    } catch {
      throw new AgentExchangeError("invalid_request");
    }
    const verifiedAt = now();
    if (
      verified.userVerified !== true ||
      verified.subject !== exchange.requester.subject ||
      verified.verifierOrigin !== exchange.requester.authority ||
      verified.credentialId.trim().length === 0 ||
      !validRpIdForOrigin(verified.rpId, verified.verifierOrigin) ||
      verifiedAt < exchange.createdAt ||
      verifiedAt >= exchange.expiresAt
    ) {
      throw new AgentExchangeError("invalid_request");
    }
    const evidence: AgentExchangeWebAuthnApprovalEvidence = Object.freeze({
      challenge,
      credentialIdHash: await digest({
        credentialId: verified.credentialId,
        domain: "org.absolutejs.agent-exchange.webauthn-credential.v1",
      }),
      requestDigest: challenge,
      rpId: verified.rpId,
      subject: verified.subject,
      userVerified: true,
      verifiedAt,
      verifierOrigin: verified.verifierOrigin,
    });
    await options.agency.approve({
      actionId: exchange.actionId,
      approvedBy: evidence.subject,
      approvedUntil: exchange.expiresAt,
      conditions: { agentExchangeWebAuthn: evidence },
    });
    return evidence;
  };

  const issueLease = async (exchangeId: string) => {
    const exchange = structuredClone(await options.store.get(exchangeId));
    if (exchange === undefined) {
      throw new AgentExchangeError("exchange_not_found");
    }
    await requiredWebAuthnEvidence(exchange);
    return options.agency.issueLease(exchange.actionId);
  };

  const execute: AgentExchangeSender["execute"] = async ({
    exchangeId,
    leaseId,
  }) => {
    const exchange = structuredClone(await options.store.get(exchangeId));
    if (exchange === undefined) {
      throw new AgentExchangeError("exchange_not_found");
    }
    await requiredWebAuthnEvidence(exchange);

    const action = await options.agency.getAction(exchange.actionId);
    if (
      action.action !== "agent_exchange.deliver" ||
      exchange.exchangeId !== exchangeId ||
      exchangeId !== "xchg_" + action.actionId.slice(4) ||
      action.createdAt !== exchange.createdAt ||
      action.inputDigest !==
        (await digest(safeRequestInput(exchange, exchange.nonce)))
    )
      throw new AgentExchangeError("invalid_request");
    if (
      exchange.mandateId &&
      (await options.agency.inspect()).reviews.some(
        (r) => r.actionId === exchange.actionId && r.decision === "no-effect",
      )
    )
      throw new AgentExchangeError("mandate_revoked");
    const requestDigest = await exchangeRequestDigest(exchange);
    const executed = await options.agency.execute({
      actionId: exchange.actionId,
      executor: "agent-exchange:sender",
      leaseId,
      run: async () => {
        if ((await options.store.getReceiptDigest(exchangeId)) !== undefined)
          throw new AgentExchangeError("transport_failed");
        const grant = await authorizeExchange(
          options.guard,
          exchange,
          "source",
          now,
        );
        let sensitive:
          Awaited<ReturnType<typeof options.source.read>> | undefined;
        try {
          try {
            sensitive = await recordAgentExchangeCall(
              "source",
              "read",
              () => options.source.read(structuredClone(exchange)),
              (value) => {
                try {
                  validateSensitiveValue(value, exchange, maxSecretBytes);
                  return true;
                } catch {
                  return false;
                }
              },
            );
            validateSensitiveValue(sensitive, exchange, maxSecretBytes);
          } catch (error) {
            if (
              error instanceof AgentExchangeError &&
              error.code === "source_failed"
            ) {
              throw error;
            }
            throw new AgentExchangeError("source_failed");
          }

          let recipientKey;
          const usableKey = (
            key: Awaited<ReturnType<typeof options.keyDirectory.resolve>>,
          ) =>
            key.keyId.trim().length > 0 &&
            key.publicKey instanceof Uint8Array &&
            key.publicKey.length > 0;
          try {
            recipientKey = await recordAgentExchangeCall(
              "keys",
              "resolve",
              () => options.keyDirectory.resolve(structuredClone(exchange)),
              usableKey,
            );
            if (!usableKey(recipientKey)) {
              throw new Error("invalid key");
            }
          } catch {
            throw new AgentExchangeError("key_resolution_failed");
          }

          const authenticatedContext = await agentExchangeContext(exchange);
          let envelope: Uint8Array;
          try {
            envelope = await options.e2ee.seal({
              authenticatedContext,
              plaintext: sensitive.bytes,
              recipientPublicKey: recipientKey.publicKey,
            });
          } catch {
            throw new AgentExchangeError("protection_failed");
          }

          await authorizeExchange(
            options.guard,
            exchange,
            "transport",
            now,
            grant,
          );
          let receipt: AgentExchangeReceipt;
          try {
            receipt = await recordAgentExchangeCall(
              "delivery",
              "deliver",
              () =>
                options.transport.deliver({
                  authenticatedContext,
                  envelope,
                  recipientKeyId: recipientKey.keyId,
                  request: structuredClone(exchange),
                }),
              (delivered) => validReceipt(delivered, exchange),
              recipientDecided,
            );
          } catch (error) {
            if (error instanceof AgentExchangeError)
              throw new AgentExchangeError(error.code);
            throw new AgentExchangeError("transport_failed");
          }
          assertNoSensitiveValue(receipt, sensitive.bytes, "delivery receipt");
          if (!validReceipt(receipt, exchange)) {
            throw new AgentExchangeError("transport_failed");
          }
          receipt = structuredClone(receipt);
          validateExchangeReceipt(receipt, exchange, requestDigest, now());
          const { reference, ...fields } = receipt;
          receipt = {
            ...fields,
            ...projectExchangeReference(options.guard, exchange, reference),
          };
          assertNoSensitiveValue(receipt, sensitive.bytes, "delivery receipt");
          const resultHash = await digest(receipt);
          await options.store.saveReceipt({
            exchangeId,
            digest: resultHash,
          });
          if (
            (await options.store.getReceiptDigest(exchangeId)) !== resultHash
          ) {
            recordAgentExchangeProblem("store", "saveReceipt", "invalid");
            throw new AgentExchangeError("transport_failed");
          }
          return receipt;
        } finally {
          sensitive?.bytes.fill(0);
        }
      },
    });

    validateExchangeReceipt(executed.result, exchange, requestDigest, now());
    const committed = await options.store.getReceiptDigest(exchangeId);
    if (
      committed !== undefined &&
      committed !== (await digest(executed.result))
    )
      throw new AgentExchangeError("transport_failed");
    return Object.freeze({
      agencyReceipt: executed.receipt,
      receipt: executed.result,
    });
  };

  return Object.freeze({
    approve,
    beginApproval,
    execute,
    issueLease,
    request,
  });
};

export const createAgentExchangeSender = (
  options: AgentExchangeSenderOptions,
): AgentExchangeSender => senderWith(watchedSenderOptions(options));

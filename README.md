# `@absolutejs/agent-exchange`

Verified, purpose-bound, model-blind sensitive-value exchange for humans and
agents. It composes existing AbsoluteJS primitives instead of creating another
permission or transport system:

```text
Auth identity and delegation
        ↓
Agency approval and single-use execution lease
        ↓
deterministic source tool → E2EE envelope → deterministic recipient sink
        ↓
A2A carries an opaque exchange reference and redacted receipt
```

The default processing mode is `tool-confined`. Protected bytes are supplied to
trusted tools, wiped on every completion path, and excluded from the request,
Agency ledger, A2A task history, errors, telemetry, and receipts.

> This is an experimental `0.x` release and has not been independently audited.
> Phishing resistance is available only when every declared assurance requirement
> is actually satisfied; email and SMS codes remain bearer credentials.

## Explicit assurance

Every request declares three independent assurances. The phishing-resistant shape
is intentionally unrepresentable with a bearer credential or general execution:

```ts
assurance: {
  approval: "webauthn-verifier-bound",
  credential: "sender-constrained",
  execution: "purpose-bound",
}
```

For this mode, `beginApproval()` derives a domain-separated SHA-256 challenge from
the complete immutable exchange. `approve()` accepts only a configured approval
provider's verified WebAuthn result for the requester's exact subject and authority
origin. The resulting Agency approval stores a hash of the credential identifier,
never the assertion or raw identifier. Both lease issuance and execution re-check
that evidence against the current request.

This follows WebAuthn's requirements to validate the challenge, origin, RP ID hash,
user-presence flag, and—when requested—the user-verification flag. The provider
must request user verification and perform the cryptographic assertion validation.

When an upstream provider issues bearer access tokens but Absolute PaaS confines
them to a deterministic broker, the request uses a separate, deliberately weaker
shape:

```ts
assurance: {
  approval: "webauthn-verifier-bound",
  credential: "token-confined-broker",
  execution: "purpose-bound",
}
```

This means the token is inaccessible to both agents and restricted to one approved
tool operation, but the upstream resource itself does not cryptographically bind
the access token to the broker. It must never be described as equivalent to a
sender-constrained DPoP or mTLS token.

### Standing mandates

Long-running agent-to-agent automation uses a separate assurance value:

```ts
assurance: {
  approval: "standing-mandate",
  credential: "token-confined-broker",
  execution: "purpose-bound",
}
```

`createAgentExchangeStandingMandateAuthority()` issues and verifies a compact JWS
whose canonical payload binds the owner, requesting agent, executing agent, exact
OAuth agent delegation, account, provider, origin, operation, purpose, risk class, secret kind, activation
window, expiry, and total use limit. Issuance requires fresh, user-verified WebAuthn
evidence. Authorization additionally requires the request's `delegationId` to be
present as its independently authenticated agent delegation, requires the
request's separate `mandateId` to equal the signed mandate ID, and atomically
consumes the exchange ID in a revocation
store. The JWS is not placed in A2A task history.

The core accepts interchangeable JWS signer, verifier, and durable store
implementations. Production verifiers must authenticate the trusted issuer and
key ID, enforce the explicit JWS type and allowed algorithm, and reject unknown or
revoked registrations. The memory store is for tests and local development only.

This design uses the signed-payload format from
[RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), canonical JSON rules from
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), the narrow actions and
locations model from [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396), and the
separate subject/actor semantics described by
[RFC 8693](https://www.rfc-editor.org/rfc/rfc8693). It does not make the wire
contract depend on an unfinished transaction-token or chain-delegation draft.

## Security invariants

- Every request binds requester, recipient, purpose, service origin, account
  reference, operation, assurance, expiry, nonce, processing mode, and
  `maximumUses: 1`.
- Agency authorizes the metadata-only action and consumes the execution lease
  before a source is read.
- Recipient consent is checked against the same request.
- The receiver authenticates the envelope, then atomically consumes the nonce
  before sink execution. Invalid ciphertext cannot burn a legitimate exchange.
- Source, envelope, transport, and sink failures become allowlisted error codes;
  dependency error messages never cross the boundary.
- Receipts and sink references are scanned for direct, UTF-8, hexadecimal, base64,
  and base64url representations of the protected value.
- High-risk recovery, administrative, security-setting, money movement, and export
  flows are denied unless the host explicitly opts them in.
- Standing mandates are exact-match allowlists, never wildcard scopes. Revocation,
  replay prevention, expiry, and total use limits are enforced by one atomic store.

## A2A boundary

`@absolutejs/agent-exchange/a2a` adds the Agent Exchange extension to an Agent
Card and creates request messages containing only an opaque exchange reference and
safe metadata. Envelopes are delivered through the configured exchange transport,
not persisted in ordinary A2A task history.

See [SECURITY.md](./SECURITY.md) before using real protected data.

## Interchangeable sources

Source integrations live in the public
[`absolutejs/agent-exchange-sources`](https://github.com/absolutejs/agent-exchange-sources)
monorepo so this core never depends on mailbox, SMS, vault, or device-provider
SDKs.

The first adapter is `@absolutejs/agent-exchange-email`. It binds deterministic
Gmail, Microsoft Graph, or IMAP retrieval from `@absolutejs/email` to the same
`SensitiveValueSource` API:

```bash
bun add @absolutejs/agent-exchange @absolutejs/agent-exchange-email @absolutejs/email
```

Verification-code retrieval remains absent from model-facing manifests. The
adapter hands mutable bytes directly to this package for encryption, and this
package wipes them after delivery.

## Health checks

`@absolutejs/agent-exchange/health` exports `createAgentExchangeHealthChecks`
for `@absolutejs/health`. There is nothing to wire: senders, receivers and
mandate authorities record each call to the dependencies you give them. The
sender and receiver turn every dependency failure into one safe error code and
log nothing, so these checks are where a broken vault or consent store shows.

```ts
import { createHealthChecker, healthPlugin } from "@absolutejs/health";
import { createAgentExchangeHealthChecks } from "@absolutejs/agent-exchange/health";

const checker = createHealthChecker({
  checks: createAgentExchangeHealthChecks({
    // Leave out the parts this app doesn't run.
    exclude: ["agent_exchange_mandates", "agent_exchange_approval"],
  }),
});
app.use(await healthPlugin({ checker })); // GET /readyz, GET /readyz/describe
```

| Check                        | Fails when                                                                                                                         |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `agent_exchange_store`       | The exchange store fails. Missing tables or refused credentials fail at once.                                                      |
| `agent_exchange_agency`      | Agency fails while requesting, approving, leasing or running. Agency refusing an action doesn't count.                             |
| `agent_exchange_source`      | The secret source throws or returns values the exchange can't use.                                                                 |
| `agent_exchange_keys`        | Recipient keys can't be resolved, or resolve to unusable keys.                                                                     |
| `agent_exchange_seal`        | Encrypting for the recipient fails.                                                                                                |
| `agent_exchange_delivery`    | Recipients can't be reached or return receipts that don't match. A recipient declining doesn't count. (degraded)                   |
| `agent_exchange_messaging`   | The secure-messaging transport can't send to the device or save its receipts, or receipts don't match. (degraded)                  |
| `agent_exchange_approval`    | The passkey provider can't start or check approvals. A person cancelling doesn't count. (degraded)                                 |
| `agent_exchange_consent`     | The consent store can't be reached or refuses the app. Consent saying no doesn't count.                                            |
| `agent_exchange_open`        | Received envelopes keep failing to open. One bad envelope is quiet.                                                                |
| `agent_exchange_replay`      | The replay store fails. A replay it catches doesn't count.                                                                         |
| `agent_exchange_sink`        | The sink throws or rejects the secret.                                                                                             |
| `agent_exchange_mandates`    | The mandate store, signer or verifier fails. A forged, expired, exhausted or revoked mandate doesn't count.                        |
| `agent_exchange_broker`      | The token-confined broker's store, credential resolver or provider calls fail. One expired credential only warns.                  |
| `agent_exchange_oauth`       | The OAuth provider's PAR or token endpoint, session store or DPoP signer fails. A refused client fails at once.                    |
| `agent_exchange_permissions` | The permission store (allow once, always allow, deny) fails.                                                                       |
| `agent_exchange_relay`       | The local delivery relay store fails.                                                                                              |
| `agent_exchange_leaks`       | A secret reached a delivery receipt, a sink result or a broker provider's result. Fails at once, with no startup grace. (degraded) |

The broker, OAuth, permissions, relay and messaging checks come from the
providers (`@absolutejs/agent-exchange-broker`, `-oauth`, `-permissions`,
`-local`, `-secure-messaging`), which record into the same log; leave them out
with `exclude` when you don't use those providers.

Providers record with the recorders exported from `/health`. When a provider's
error must stay generic, it says the kind with `agentExchangeFailure(kind)`
(thrown, or passed as `cause`): only that kind and the error's name are read.
Postgres SQLSTATEs, HTTP statuses, network errors and Redis refusals
(`NOAUTH`, `WRONGPASS`, `READONLY`, `OOM`, `LOADING`) are classified without
help.

Each dependency is judged by itself. A check warns on any failure in the last
15 minutes, and fails after 3 in a row with no success between, or when at
least half of 5 or more calls failed. For 2 minutes after the checks are
created, a failing check passes as "Starting" with `observed.wouldBe`. All
checks are for the team; impact is partial outage unless marked. Change any of
it with `windowMs`, `failAfter`, `graceMs` and `describe`. Messages name
dependencies, methods and outcome kinds only, never a request, secret or
principal.

## Release compatibility

The `0.7.x` line uses the version-bound `@absolutejs/e2ee@0.8.x`
certification contract and the separately certified provider runtimes. Provider
admission remains the host's responsibility; a compatible type does not replace
release-specific security evidence.

## License

Business Source License 1.1. Production use is free except offering it as a competing hosted secret sharing, credential exchange, or sensitive-value delivery service (such as 1Password, Bitwarden Send, or Doppler); see the Additional Use Grant in [LICENSE](./LICENSE). Converts to Apache 2.0 on December 9, 2030.

### A2A 0.6 delivery

Treat an exchange request as a side effect. Bind the sender and receiver grants independently to verified tenant, caller, intended recipient, destination and exchange ID. Persist the original output of toA2aAgentExchangeMessage for retries. Calling the builder again generates a different message ID. Keep protected content out of the A2A payload. A delivery grant does not authorize opening or fulfilling the exchange.

The sender keeps the host business key out of new wire requests. Downstream sinks should use the exchange ID for delivery deduplication. Resolve pending Agency claims with verified evidence before authorizing any further work.

## Migration to 0.7.0

Use Agency 0.9 with a tenant-bound instance, operation authorization, trusted live policy revision and protected results. Review legacy pending actions offline and reissue approvals. Reuse a stable business key and exact inputs. Never automatically resubmit uncertain work. Each exchange requires idempotencyKey. Use A2A 0.6 for Agency-enabled transports.

## Migrating to 0.8

Pause all workers and archive old requests, approvals, consumed use IDs, replay rows and receipts. Reconcile started operations offline. Quarantine old IDs even if a receipt is absent. Use a fresh ID namespace and reissue prepared requests and approvals. The authenticated context now covers creation time and mandate identity. A v2 receipt cannot prove the v3 request digest.

Bind each sender, receiver and broker to a verified tenant and caller. Set `guard` to an object with tenantId, callerId, authorize and projectReference. The host must independently load the approved request by exchangeId, verify this principal, destination, policy revision, revocation and active consent for the requested step, and return { prepared, authorizationId, expiresAt }. Throw on denial. Reuse the same authorization ID through one attempt. Project only safe opaque references or set projectReference to "omit". Keep raw values, tokens and envelopes out of logs and model-visible output.

Receivers and brokers require a durable ledger. Use Reliability’s createPostgresToolLedger with TOOL_LEDGER_SCHEMA_SQL, tenant set to tenantId and account set to callerId. Supply a protected immutable save/load store. All workers for the principal must use the same ledger. The explicit guard value "synthetic" is for isolated tests only. Retire the old replay-only receiver option. Consent checks must be repeatable. Mandates count an exact exchange once and must stay current. Migrate the mandate store before traffic resumes.

Use ledger.pending() for uncertain dispatch. Verify quiescence and the destination outcome before ledger.resolve with the original business key, reviewId, actor, evidence and reason. Confirm only the exact verified receipt including requestDigest or record verified no-effect and obtain a new authorization. A standing mandate requires a new mandate and exchange after no effect. Never automatically resubmit. A completed retry still requires active authorization. Use protected records for later audit after expiration.

The sender stores only a receipt digest in the exchange store. Implement atomic saveReceipt({exchangeId,digest}) and getReceiptDigest(exchangeId). Agency owns the protected result and the operator review path. Reconcile any conflicting digest before releasing a result. Review both sides independently when a transport loses an acknowledgement.

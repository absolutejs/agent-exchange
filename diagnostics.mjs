// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/agent-exchange", name: "validateAgentExchangeInput" },
  { from: "@absolutejs/agent-exchange", name: "validateAgentExchangeRequest" },
];
function inspect(input, { absent, unknown }) {
  function exchangeRequest(r, c) {
    const option = (key) => c.argumentLiteral(1, key);
    for (const key of [
      "requester.authority",
      "recipient.authority",
      "resource.origin",
    ])
      endpoint(r, key, true, option("allowInsecureLocalhost"));
    for (const key of [
      "requester.agentId",
      "requester.subject",
      "recipient.agentId",
      "recipient.subject",
      "purpose",
      "secretKind",
      "resource.accountRef",
      "resource.operation",
      "resource.provider",
    ])
      r.text(key);
    if (r.get("idempotencyKey") !== absent) r.text("idempotencyKey");
    const approval = r.get("assurance.approval"),
      credential = r.get("assurance.credential"),
      execution = r.get("assurance.execution"),
      mandate = r.get("mandateId");
    choice(r, "approval", approval, [
      "policy",
      "standing-mandate",
      "webauthn-verifier-bound",
    ]);
    if (approval !== unknown) {
      const standing = approval === "standing-mandate",
        policy = approval === "policy";
      choice(
        r,
        "credential",
        credential,
        standing
          ? ["token-confined-broker"]
          : [
              "origin-bound",
              "sender-constrained",
              policy ? "bearer" : "token-confined-broker",
            ],
      );
      choice(
        r,
        "execution",
        execution,
        policy ? ["general", "purpose-bound"] : ["purpose-bound"],
      );
      if (standing) r.text("mandateId");
      else if (mandate === unknown) r.pending.add("mandateId");
      else if (mandate !== absent)
        r.errors.add("Only standing mandates accept mandateId");
    }
    const keys = c.members?.("assurance", "registry");
    if (
      keys?.some(
        (x) => !["approval", "credential", "execution"].includes(x.name),
      )
    )
      r.errors.add("Unexpected assurance field");
    const now = option("now"),
      ttl = option("maxTtlMs"),
      expiry = r.get("expiresAt");
    bound(r, "now", now, Number.MAX_SAFE_INTEGER, 0);
    bound(r, "maxTtlMs", ttl, Number.MAX_SAFE_INTEGER);
    bound(r, "expiresAt", expiry, Number.MAX_SAFE_INTEGER);
    if (
      typeof now === "number" &&
      typeof expiry === "number" &&
      (expiry <= now || (typeof ttl === "number" && expiry > now + ttl))
    )
      r.errors.add("Exchange expiration outside allowed lifetime");
    const mode = r.get("processingMode");
    if (c.name === "validateAgentExchangeRequest") {
      for (const key of ["actionId", "exchangeId", "nonce"]) r.text(key);
      bound(r, "maximumUses", r.get("maximumUses"), 1);
      choice(r, "processingMode", mode, ["tool-confined"]);
      bound(
        r,
        "createdAt",
        r.get("createdAt"),
        typeof now === "number" ? now : Number.MAX_SAFE_INTEGER,
        0,
      );
    } else {
      const allowed = c
        .argumentMembers?.(1, "allowedProcessingModes", "list")
        ?.map((m) => m.literal("$self"));
      if (
        mode === unknown ||
        allowed?.includes(unknown) ||
        (!allowed && option("allowedProcessingModes") === unknown)
      )
        r.pending.add("processing modes");
      else if (!allowed?.includes(mode === absent ? "tool-confined" : mode))
        r.errors.add("Processing mode is outside the allowlist");
    }
  }
  function endpoint(r, key, origin = false, local = false) {
    const value = r.get(key);
    if (value === unknown) {
      r.pending.add(key);
      return;
    }
    if (typeof value === "string" && value.trim() === value)
      try {
        const url = new URL(value);
        if (
          !url.username &&
          !url.password &&
          (!origin || url.origin === value)
        ) {
          if (url.protocol === "https:") return;
          if (
            url.protocol === "http:" &&
            ["localhost", "127.0.0.1"].includes(url.hostname)
          ) {
            if (local === true) return;
            if (local === unknown) {
              r.pending.add("allowInsecureLocalhost");
              return;
            }
          }
        }
      } catch {}
    r.errors.add(
      "Use a credential-free HTTPS " +
        (origin ? "origin" : "URL") +
        " for " +
        key,
    );
  }
  function choice(r, key, v, values) {
    if (v === unknown) r.pending.add(key);
    else if (typeof v !== "string" || !values.includes(v))
      r.errors.add("Unsupported " + key);
  }
  function bound(r, key, value, max, min = 1) {
    if (value === unknown) r.pending.add(key);
    else if (
      typeof value !== "number" ||
      !Number.isSafeInteger(value) ||
      value < min ||
      value > max
    )
      r.errors.add("Invalid " + key + " range");
  }
  exchangeRequest(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};

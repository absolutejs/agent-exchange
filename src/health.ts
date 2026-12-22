/**
 * `@absolutejs/agent-exchange/health` — the health checks of Agent Exchange,
 * for `@absolutejs/health`. Each check is described, so a status page can
 * import it. All of them are for the team.
 *
 *   const checker = createHealthChecker({
 *     checks: createAgentExchangeHealthChecks({
 *       exclude: ["agent_exchange_mandates"], // parts the app doesn't use
 *     }),
 *   });
 *
 * Nothing to wire: `createAgentExchangeSender`, `createAgentExchangeReceiver`
 * and `createAgentExchangeStandingMandateAuthority` record each call to the
 * dependencies they are given, and every protected value caught on a surface
 * it must never reach. The sender and receiver turn dependency failures into
 * one safe error code and log nothing, so these checks are where they show.
 * Decisions don't count: consent saying no, a replay caught, a mandate that
 * is exhausted, revoked or forged, a passkey the person cancels, Agency
 * refusing, a recipient declining. Messages name dependencies, methods and
 * outcome kinds only: never a request, secret, principal or purpose.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import {
  agentExchangeCounts,
  agentExchangeHealthEvents,
  type AgentExchangeFailureKind,
  type AgentExchangeHealthEvent,
  type AgentExchangeHealthSeries,
} from "./healthLog";

export {
  clearAgentExchangeHealthLog,
  type AgentExchangeHealthEvent,
} from "./healthLog";
/* For Agent Exchange providers (the broker, OAuth, permissions, the local
 * relay) to record into the same log, so their checks sit beside these. */
export {
  AGENT_EXCHANGE_FAILURE,
  agentExchangeFailure,
  agentExchangeFailureKind,
  recordAgentExchangeCall,
  recordAgentExchangeFailure,
  recordAgentExchangeProblem,
  recordAgentExchangeSuccess,
  watchAgentExchangeCalls,
  type AgentExchangeFailureHint,
  type AgentExchangeFailureKind,
  type AgentExchangeHealthSeries,
  type AgentExchangeWatchOptions,
} from "./healthLog";

export type AgentExchangeHealthCheckName =
  | "agent_exchange_store"
  | "agent_exchange_agency"
  | "agent_exchange_source"
  | "agent_exchange_keys"
  | "agent_exchange_seal"
  | "agent_exchange_delivery"
  | "agent_exchange_messaging"
  | "agent_exchange_approval"
  | "agent_exchange_consent"
  | "agent_exchange_open"
  | "agent_exchange_replay"
  | "agent_exchange_sink"
  | "agent_exchange_mandates"
  | "agent_exchange_broker"
  | "agent_exchange_oauth"
  | "agent_exchange_permissions"
  | "agent_exchange_relay"
  | "agent_exchange_leaks";

export type AgentExchangeHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. A caught leak is never graced. */
  graceMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly AgentExchangeHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<
    Record<AgentExchangeHealthCheckName, Partial<HealthDescription>>
  >;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/agent-exchange";
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* Refused credentials or missing tables stop everything until fixed. */
const LASTING: readonly AgentExchangeHealthEvent["kind"][] = [
  "credentials",
  "schema",
];
const REASONS: Partial<Record<AgentExchangeFailureKind, string>> = {
  expired: ": the credentials it hands out have expired",
  invalid: ": it returns values the exchange can't use",
  busy: ": it is rate limiting or out of capacity",
  conflict: ": writes keep colliding",
  credentials: ": it refuses the app's credentials",
  down: ": it can't be reached",
  empty: ": it keeps finding nothing to read",
  full: ": it is out of space",
  permission: ": it refuses the app's role",
  readonly: ": it only accepts reads",
  rejected: ": it refuses the request",
  schema: ": its tables are missing or out of date",
  timeout: ": it doesn't answer in time",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly AgentExchangeHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly AgentExchangeHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

export const createAgentExchangeHealthChecks = (
  options: AgentExchangeHealthOptions = {},
) => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: AgentExchangeHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: AgentExchangeHealthSeries,
    words: { failed: string; working: string },
    settings: { quiet?: AgentExchangeFailureKind; share?: number } = {},
  ) => {
    const since = now() - windowMs;
    const tolerated = settings.share ?? 0;
    const events = agentExchangeHealthEvents(series).filter(
      (event) => event.at >= since,
    );
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = agentExchangeCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        key,
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const observed = {
      failing: parts
        .filter((part) => part.failures.length > 0)
        .map((part) => part.key),
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return last !== undefined && LASTING.includes(last.kind);
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        "fail",
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken) return verdict("fail", message(broken), observed);
    // A quiet kind only counts in a row or as a broken share: anyone can
    // send one forged request.
    const some = parts.find(
      ({ failures, share }) =>
        failures.some((event) => event.kind !== settings.quiet) &&
        share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    return verdict("pass", words.working, observed);
  };

  const part = (
    name: AgentExchangeHealthCheckName,
    series: AgentExchangeHealthSeries,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    words: { failed: string; working: string },
    settings?: { quiet?: AgentExchangeFailureKind },
  ) =>
    add(name, { impact: "partial_outage", ...description }, () =>
      judge(series, words, settings),
    );

  part(
    "agent_exchange_store",
    "store",
    {
      summary:
        "The exchange store fails, so exchanges can't be saved or found and receipts can't be recorded. Missing tables fail at once.",
      title: "Agent exchange store",
    },
    {
      failed: "The exchange store failed",
      working: "The exchange store answers",
    },
  );

  part(
    "agent_exchange_agency",
    "agency",
    {
      summary:
        "Agency fails while requesting, approving, leasing or running exchanges. Agency refusing an action (a kill switch, a denied or expired action) doesn't count.",
      title: "Agent exchange approvals",
    },
    {
      failed: "Agency failed",
      working: "Agency answers",
    },
  );

  part(
    "agent_exchange_source",
    "source",
    {
      summary:
        "The secret source (an inbox, a vault or a credential broker) can't be read or returns values the exchange can't use, so no exchange can be sent. Finding nothing to read (no email yet) only counts when it keeps happening.",
      title: "Agent exchange secret source",
    },
    {
      failed: "Reading the secret source failed",
      working: "The secret source answers",
    },
    // Nothing to read yet (no email has arrived) is normal once in a while.
    { quiet: "empty" },
  );

  part(
    "agent_exchange_keys",
    "keys",
    {
      summary:
        "Recipient keys can't be resolved, or resolve to unusable keys, so exchanges can't be encrypted for their recipients.",
      title: "Agent exchange recipient keys",
    },
    {
      failed: "Resolving recipient keys failed",
      working: "Recipient keys resolve",
    },
  );

  part(
    "agent_exchange_seal",
    "seal",
    {
      summary:
        "Encrypting exchanges for their recipients fails, so nothing can be sent.",
      title: "Agent exchange encryption",
    },
    {
      failed: "Encrypting exchanges failed",
      working: "Exchanges encrypt",
    },
  );

  part(
    "agent_exchange_delivery",
    "delivery",
    {
      impact: "degraded",
      summary:
        "Recipients can't be reached, fail, or answer with receipts that don't match the exchange. A recipient declining (no consent, a replay, a mandate that doesn't allow it) doesn't count.",
      title: "Agent exchange delivery",
    },
    {
      failed: "Delivering exchanges failed",
      working: "Recipients accept deliveries",
    },
  );

  part(
    "agent_exchange_messaging",
    "messaging",
    {
      impact: "degraded",
      summary:
        "The secure-messaging transport can't send to the recipient's device, can't save or read delivery receipts, or gets receipts that don't match. A recipient that never answers shows up under delivery.",
      title: "Agent exchange secure messaging",
    },
    {
      failed: "Secure messaging for exchanges failed",
      working: "Secure messaging sends and keeps receipts",
    },
  );

  part(
    "agent_exchange_approval",
    "approval",
    {
      impact: "degraded",
      summary:
        "The passkey approval provider can't start or check approvals. A person cancelling or failing a passkey doesn't count.",
      title: "Agent exchange passkey approval",
    },
    {
      failed: "The passkey approval provider failed",
      working: "Passkey approvals answer",
    },
  );

  part(
    "agent_exchange_consent",
    "consent",
    {
      summary:
        "The recipient's consent store can't be reached or refuses the app, so no exchange can be received. Consent saying no doesn't count.",
      title: "Agent exchange consent",
    },
    {
      failed: "Checking consent failed",
      working: "Consent answers",
    },
  );

  part(
    "agent_exchange_open",
    "open",
    {
      summary:
        "Received exchanges can't be decrypted. One bad envelope from a sender only counts when they keep failing.",
      title: "Agent exchange decryption",
    },
    {
      failed: "Opening received exchanges failed",
      working: "Received exchanges open",
    },
    // Anyone can send one envelope that doesn't open.
    { quiet: "error" },
  );

  part(
    "agent_exchange_replay",
    "replay",
    {
      summary:
        "The replay store fails, so received exchanges can't be checked for reuse and are all refused. A replay it catches doesn't count.",
      title: "Agent exchange replay protection",
    },
    {
      failed: "The replay store failed",
      working: "The replay store answers",
    },
  );

  part(
    "agent_exchange_sink",
    "sink",
    {
      summary:
        "The sink that uses a received secret (signing in, submitting a form) fails or rejects it.",
      title: "Agent exchange sink",
    },
    {
      failed: "The sink failed",
      working: "The sink accepts exchanges",
    },
  );

  part(
    "agent_exchange_mandates",
    "mandates",
    {
      summary:
        "The standing mandate store, signer or verifier fails, so mandates can't be issued, checked, used or revoked. A forged, expired, exhausted or revoked mandate doesn't count.",
      title: "Agent exchange standing mandates",
    },
    {
      failed: "Standing mandates failed",
      working: "Standing mandates answer",
    },
  );

  part(
    "agent_exchange_broker",
    "broker",
    {
      summary:
        "The token-confined broker's store, credential resolver or provider calls fail, or resolve expired credentials, so brokered operations can't run. Expired credentials for one account only count when they keep coming.",
      title: "Agent exchange token broker",
    },
    {
      failed: "The token broker failed",
      working: "The token broker answers",
    },
  );

  part(
    "agent_exchange_oauth",
    "oauth",
    {
      summary:
        "The OAuth provider's pushed-authorization or token endpoint, the authorization session store or the DPoP signer fails. A refused client fails at once; one code that can't be redeemed (expired, already used) only counts when they keep failing.",
      title: "Agent exchange OAuth",
    },
    {
      failed: "The OAuth handoff failed",
      working: "The OAuth handoff answers",
    },
    // Anyone can send back a stale or reused code.
    { quiet: "rejected" },
  );

  part(
    "agent_exchange_permissions",
    "permissions",
    {
      summary:
        "The permission store fails, so allow-once and always-allow requests can't be created, found or decided.",
      title: "Agent exchange permissions",
    },
    {
      failed: "The permission store failed",
      working: "The permission store answers",
    },
  );

  part(
    "agent_exchange_relay",
    "relay",
    {
      summary:
        "The local delivery relay store fails, so codes can't reach local recipients.",
      title: "Agent exchange local relay",
    },
    {
      failed: "The local relay store failed",
      working: "The local relay store answers",
    },
  );

  /* A protected value was caught on a surface it must never reach. The catch
   * stopped it, but whatever put it there (a transport, a sink) is broken,
   * so this fails at once, with no grace. */
  if (!excluded.has("agent_exchange_leaks")) {
    const name: AgentExchangeHealthCheckName = "agent_exchange_leaks";
    checks.push({
      check: () => {
        const since = now() - windowMs;
        const caught = agentExchangeHealthEvents("leaks").filter(
          (event) => event.at >= since && !event.ok,
        );
        const surfaces = [...new Set(caught.map((event) => event.key))];
        const observed = { caught: caught.length, surfaces, windowMs };
        return caught.length === 0
          ? verdict("pass", "No protected value reached a result", observed)
          : verdict(
              "fail",
              `A protected value reached the ${surfaces.join(", ")} ${times(caught.length)} ${inWindow}; the exchange was stopped`,
              observed,
            );
      },
      describe: {
        impact: "degraded",
        summary:
          "A secret showed up in a delivery receipt, a sink result or a broker provider's result. Agent Exchange stopped it, but the dependency that returned it is leaking.",
        title: "Agent exchange secret leaks",
        ...(options.group &&
          options.describe?.[name]?.audience === "public" && {
            group: options.group,
          }),
        ...options.describe?.[name],
        audience: options.describe?.[name]?.audience ?? "team",
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  }

  return checks;
};

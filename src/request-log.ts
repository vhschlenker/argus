/**
 * Helpers for Pangolin's request audit log (/org/{orgId}/logs/request):
 * reason-code labels, response slimming and client-side aggregation.
 *
 * Everything here operates on responses that already passed redaction in
 * pangolinGet, so it can only drop or reshape data, never reveal any.
 */

/** Reason codes, from Pangolin's server/routers/badger/logRequestAudit.ts. */
export const REASONS: Record<number, string> = {
  100: "allowed by rule",
  101: "allowed, no auth required",
  102: "valid access token",
  103: "valid header auth",
  104: "valid PIN code",
  105: "valid password",
  106: "valid email OTP",
  107: "valid SSO session",
  108: "connected client",
  109: "valid virtual API key",
  110: "allowed redirect",
  201: "resource not found",
  202: "resource blocked",
  203: "dropped by rule",
  204: "no session",
  205: "temporary request token",
  299: "no more auth methods (unauthenticated, stopped at login)",
};

export const REASON_TABLE = Object.entries(REASONS)
  .map(([code, label]) => `${code} ${label}`)
  .join("; ");

export function reasonLabel(code: unknown): string {
  return `${String(code)} ${REASONS[Number(code)] ?? "unknown"}`;
}

const MAX_TEXT = 200;

function truncate(value: unknown, max = MAX_TEXT): unknown {
  if (typeof value !== "string" || value.length <= max) return value;
  return `${value.slice(0, max)}…[+${value.length - max} chars]`;
}

export type LogEntry = Record<string, unknown>;

function entriesOf(body: unknown): LogEntry[] {
  const log = (body as { data?: { log?: unknown } } | null)?.data?.log;
  return Array.isArray(log) ? (log as LogEntry[]) : [];
}

function totalOf(body: unknown): number | undefined {
  const total = (body as { data?: { pagination?: { total?: unknown } } } | null)?.data?.pagination?.total;
  return typeof total === "number" ? total : undefined;
}

/**
 * Shrink a request-log response for the model: drop filterAttributes
 * (distinct values for the dashboard's filter dropdowns, up to 500 paths),
 * drop fields Pangolin never records (userAgent, headers: always null),
 * truncate long paths and URLs, and label reason codes.
 */
export function slimRequestLog(body: unknown): unknown {
  const data = (body as { data?: Record<string, unknown> } | null)?.data;
  if (!data || typeof data !== "object") return body;
  const { filterAttributes: _dropped, ...rest } = data;
  return {
    ...(body as object),
    data: {
      ...rest,
      log: entriesOf(body).map((entry) => {
        const { userAgent, headers, orgId: _org, ...kept } = entry;
        return {
          ...kept,
          ...(userAgent != null && { userAgent }),
          ...(headers != null && { headers }),
          reason: reasonLabel(entry.reason),
          path: truncate(entry.path),
          originalRequestURL: truncate(entry.originalRequestURL),
        };
      }),
    },
  };
}

export const GROUP_BY = ["ip", "location", "resource", "host", "path", "reason", "actor", "method", "day"] as const;
export type GroupBy = (typeof GROUP_BY)[number];

/** Dimensions shown as "top values" inside each group. */
const DETAIL_DIMS = ["ip", "location", "resource", "host", "path"] as const;
const DETAIL_TOP = 3;
const DETAIL_TEXT = 120;

function iso(timestamp: unknown): string | undefined {
  return typeof timestamp === "number" ? new Date(timestamp * 1000).toISOString() : undefined;
}

function dimValue(entry: LogEntry, dim: GroupBy): string {
  switch (dim) {
    case "resource":
      return String(entry.resourceName ?? (entry.resourceId != null ? `resource ${entry.resourceId}` : "(none)"));
    case "reason":
      return reasonLabel(entry.reason);
    case "day":
      return iso(entry.timestamp)?.slice(0, 10) ?? "(unknown)";
    default:
      return entry[dim] == null || entry[dim] === "" ? "(none)" : String(entry[dim]);
  }
}

type Group = {
  count: number;
  blocked: number;
  first: number;
  last: number;
  reasons: Map<string, number>;
  details: Map<string, Map<string, number>>;
};

function bump(map: Map<string, number>, key: string) {
  map.set(key, (map.get(key) ?? 0) + 1);
}

function top(map: Map<string, number>, n: number, max = DETAIL_TEXT): string[] {
  return [...map]
    .sort((a, b) => b[1] - a[1])
    .slice(0, n)
    .map(([value, count]) => `${String(truncate(value, max))} (${count}x)`);
}

export function summarize(entries: LogEntry[], groupBy: GroupBy, limit: number) {
  const groups = new Map<string, Group>();
  for (const entry of entries) {
    const key = dimValue(entry, groupBy);
    let group = groups.get(key);
    if (!group) {
      group = { count: 0, blocked: 0, first: Infinity, last: -Infinity, reasons: new Map(), details: new Map() };
      groups.set(key, group);
    }
    group.count++;
    if (entry.action === false) group.blocked++;
    if (typeof entry.timestamp === "number") {
      group.first = Math.min(group.first, entry.timestamp);
      group.last = Math.max(group.last, entry.timestamp);
    }
    if (groupBy !== "reason") bump(group.reasons, reasonLabel(entry.reason));
    for (const dim of DETAIL_DIMS) {
      if (dim === groupBy) continue;
      if (!group.details.has(dim)) group.details.set(dim, new Map());
      bump(group.details.get(dim)!, dimValue(entry, dim));
    }
  }

  const sorted = [...groups].sort(
    groupBy === "day" ? (a, b) => a[0].localeCompare(b[0]) : (a, b) => b[1].count - a[1].count,
  );
  return {
    distinctGroups: groups.size,
    groups: (groupBy === "day" ? sorted : sorted.slice(0, limit)).map(([value, g]) => ({
      [groupBy]: truncate(value),
      count: g.count,
      blocked: g.blocked,
      firstSeen: iso(g.first),
      lastSeen: iso(g.last),
      ...(g.reasons.size > 0 && { reasons: top(g.reasons, 5) }),
      ...Object.fromEntries(
        [...g.details].map(([dim, values]) => [
          `${dim}s`,
          { distinct: values.size, top: top(values, DETAIL_TOP) },
        ]),
      ),
    })),
  };
}

/** Upper bound on entries the summary fetches, and the page size it uses. */
export const SUMMARY_MAX_ENTRIES = 20_000;
export const SUMMARY_PAGE_SIZE = 2_000;

/**
 * Page through the request log (newest first) and aggregate. The time window
 * is pinned up front so pages don't drift; entries are de-duplicated by id
 * because offsets shift when late-buffered entries land mid-scan.
 */
export async function summarizeRequestLog(
  fetchPage: (limit: number, offset: number) => Promise<unknown>,
  groupBy: GroupBy,
  limit: number,
) {
  const seen = new Map<unknown, LogEntry>();
  let total: number | undefined;
  let offset = 0;
  while (offset < SUMMARY_MAX_ENTRIES) {
    const body = await fetchPage(SUMMARY_PAGE_SIZE, offset);
    total ??= totalOf(body);
    const page = entriesOf(body);
    for (const entry of page) seen.set(entry.id ?? `offset-${offset}-${seen.size}`, entry);
    offset += page.length;
    if (page.length < SUMMARY_PAGE_SIZE || (total !== undefined && offset >= total)) break;
  }
  const entries = [...seen.values()];
  const complete = total === undefined || entries.length >= total;
  return {
    total,
    scanned: entries.length,
    complete,
    ...(!complete && {
      note: `Only the newest ${entries.length} of ${total} entries were scanned. Counts cover that part only; narrow timeStart/timeEnd or add filters for complete numbers.`,
    }),
    groupBy,
    ...summarize(entries, groupBy, limit),
  };
}

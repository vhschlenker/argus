/**
 * GET endpoints of the Pangolin Integration API that are known or strongly
 * suspected to return secret material (e.g. /org/{orgId}/pick-site-defaults
 * returns newtSecret and publicKey). They are blocked before any request is
 * made, regardless of what a caller asks for.
 *
 * Patterns are matched against the normalized path: trailing slash
 * stripped, repeated slashes collapsed, and lowercased —
 * Pangolin's Express router matches case-insensitively, so /API-KEYS would
 * reach the same handler as /api-keys. Extra patterns must therefore be
 * written in lowercase. Extra patterns can be added at runtime via the
 * PANGOLIN_BLOCKLIST_EXTRA environment variable (comma-separated regexes).
 */
export const DEFAULT_BLOCKED_PATTERNS: RegExp[] = [
  /\/pick-site-defaults$/,
  /\/pick-client-defaults$/,
  /\/site-provisioning-keys(\/|$)/,
  /\/api-keys(\/|$)/,
  // Not /access-tokens (share links): the lists return metadata and a
  // one-way tokenHash, which redaction removes (key name). Auditing share
  // links matters because they bypass a resource's other auth.
  /virtual-api-keys(\/|$)/,
  // GET /virtual-api-key/{id} returns the decrypted secret (spec description).
  // Its /ai-budgets sub-path is budgets only and stays reachable.
  /\/virtual-api-key\/[^/]+$/,
  // Blueprint contents are YAML (or JSON) that recreates resources, including
  // their auth (passwords, PINs, header auth). YAML is opaque to the JSON-aware
  // redaction, so short secrets would pass. The /org/{orgId}/blueprints list
  // (names, source, success only) stays reachable.
  /\/blueprint(\/|$)/,
];

function loadExtraPatterns(): RegExp[] {
  const raw = process.env.PANGOLIN_BLOCKLIST_EXTRA ?? "";
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .map((s) => new RegExp(s));
}

let compiled: RegExp[] | undefined;

/**
 * (Re)compile the blocklist from the defaults plus PANGOLIN_BLOCKLIST_EXTRA.
 * Called once at startup by loadConfig so an invalid regex stops the server
 * instead of failing every request later. Throws SyntaxError on bad input.
 */
export function loadBlocklist(): RegExp[] {
  compiled = [...DEFAULT_BLOCKED_PATTERNS, ...loadExtraPatterns()];
  return compiled;
}

/** Paths arrive query-free: validatePath's charset has no '?'. */
export function normalizePath(path: string): string {
  const collapsed = path.replace(/\/{2,}/g, "/").toLowerCase();
  return collapsed.length > 1 ? collapsed.replace(/\/$/, "") : collapsed;
}

export function isBlockedPath(path: string): boolean {
  const normalized = normalizePath(path);
  return (compiled ?? loadBlocklist()).some((re) => re.test(normalized));
}

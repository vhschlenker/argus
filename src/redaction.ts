const KEY_PATTERNS: RegExp[] = [
  // Key names that indicate secret material. Matched case-insensitively
  // against every object key in the response tree.
  /secret/i,
  /passwo?rd|passphrase/i,
  // No word boundary: must also match camelCase compounds like accessToken,
  // refreshToken, sessionToken. Over-matching (e.g. tokenType) is acceptable.
  /token/i,
  /private[-_]?key|pubkey|keypair/i,
  /credential/i,
  /api[-_]?key/i,
  /psk|shared[-_]?key/i,
  // Header-shaped keys (e.g. inside JSON-encoded request headers).
  /authorization|cookie|^x-.*(key|auth)/i,
  // Webhook URLs (Slack, Discord, ...) carry their secret in the path.
  /webhook[-_]?url/i,
  // Header auth / PIN auth values on resources and alert webhooks.
  /customHeaderValue|pincode|^pin$/i,
  /signature|hmac/i,
];

// A value that looks like a machine-generated secret: long, restricted
// charset, and mixed alphanumerics. Deliberately over-matches long IDs;
// for an audit tool redacting too much is safe, redacting too little is not.
const ENTROPY_VALUE = /^[A-Za-z0-9+/_=.~-]+$/;

function looksLikeSecretValue(value: string, minLength: number): boolean {
  if (value.length < minLength) return false;
  if (!ENTROPY_VALUE.test(value)) return false;
  const hasLetter = /[A-Za-z]/.test(value);
  const hasDigit = /[0-9]/.test(value);
  return hasLetter && hasDigit;
}

function isSecretKey(key: string): boolean {
  return KEY_PATTERNS.some((re) => re.test(key));
}

export const REDACTED = "***REDACTED***";

// Embedded-token candidates inside free text. '.' and '/' are excluded so
// domain names and URL paths split into short segments and stay readable;
// a long base64 secret still yields long segments that get caught.
const FREE_TEXT_CANDIDATE = /[A-Za-z0-9+_\-=~]{16,}/g;
// "Bearer xyz", "Basic xyz", "Token xyz": the credential follows the scheme.
const AUTH_SCHEME = /\b(Bearer|Basic|Token|Digest)\s+[^\s"',;]+/gi;
// https://user:password@host
const URL_USERINFO = /(\/\/)[^/\s:@"']+:[^/\s@"']+@/g;
// ?token=..., &api_key=..., &sig=... in URLs.
const SECRET_QUERY_PARAM =
  /([?&](?:[^=&\s"']*(?:token|key|secret|passw|sig|auth|code)[^=&\s"']*)=)[^&\s"'#]+/gi;

/**
 * Redact secret-looking material from free text (upstream error messages,
 * header values, URLs, JSON-encoded blobs). Handles auth schemes, URL
 * userinfo, secret-named query parameters and long mixed alphanumeric
 * tokens embedded anywhere in the string.
 */
export function redactString(text: string): string {
  return text
    .replace(AUTH_SCHEME, (_m, scheme: string) => `${scheme} ${REDACTED}`)
    .replace(URL_USERINFO, `$1${REDACTED}@`)
    .replace(SECRET_QUERY_PARAM, `$1${REDACTED}`)
    .replace(FREE_TEXT_CANDIDATE, (candidate) =>
      looksLikeSecretValue(candidate, 16) ? REDACTED : candidate,
    );
}

/**
 * Pangolin returns several fields as JSON encoded in a string (request log
 * headers, event-streaming config, IdP apiConfig). Parse those so the key
 * rules apply inside them, then re-encode.
 */
function redactJsonString(value: string): string | undefined {
  const trimmed = value.trim();
  if (!(trimmed.startsWith("{") || trimmed.startsWith("["))) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return undefined;
  }
  if (parsed === null || typeof parsed !== "object") return undefined;
  return JSON.stringify(redactDeep(parsed));
}

function redactStringValue(value: string): string {
  if (looksLikeSecretValue(value, 32)) return REDACTED;
  return redactJsonString(value) ?? redactString(value);
}

/**
 * Name/value pair objects ({name, value} or {key, value}) are how Pangolin
 * represents custom headers (requestHeaders, hcHeaders, webhook headers).
 * The key-name rules cannot see the header name, so the value is redacted
 * unconditionally.
 */
function isNameValuePair(obj: Record<string, unknown>): boolean {
  return (
    "value" in obj &&
    (typeof obj.name === "string" || typeof obj.key === "string")
  );
}

// Identifier fields the LLM must see verbatim to make follow-up calls
// (e.g. GET /org/{orgId}/site/{niceId}). User-chosen identifiers such as
// "warehouse-west-2" would otherwise trip the value heuristics. Exempt from
// the VALUE heuristics only — the key-name rules above still apply, so e.g.
// a key matching /token/ is redacted even if it ends in "Id".
const IDENTIFIER_KEY =
  /^(?:id|name|alias|subdomain|fullDomain|baseDomain)$|[a-z](?:Id|Name)$/;

// Arrays of records whose key name trips a secret rule but whose elements
// are metadata (e.g. the share-link list: title, expiry, resource). They are
// redacted element by element instead of as a whole, so tokenHash and
// accessTokenId inside still go. Arrays only: a scalar or object under such a
// key is still redacted whole.
const RECORD_LIST_KEY = /^accessTokens$/;

function isPresent(val: unknown): boolean {
  return val !== null && val !== undefined && val !== "";
}

/**
 * Recursively redact secret material from an arbitrary JSON value before it
 * leaves the tool layer. This is a heuristic defense in depth: the upstream
 * API is the source of truth, but nothing that passes through here reaches
 * the LLM unredacted.
 */
export function redactDeep(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(redactDeep);
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const pair = isNameValuePair(obj);
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(obj)) {
      if (RECORD_LIST_KEY.test(key) && Array.isArray(val)) {
        out[key] = redactDeep(val);
      } else if ((isSecretKey(key) || (pair && key === "value")) && isPresent(val)) {
        out[key] = REDACTED;
      } else if (IDENTIFIER_KEY.test(key) && typeof val === "string") {
        out[key] = val;
      } else {
        out[key] = redactDeep(val);
      }
    }
    return out;
  }
  if (typeof value === "string") {
    return redactStringValue(value);
  }
  return value;
}

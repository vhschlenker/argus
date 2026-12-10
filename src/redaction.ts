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
];

// Additional exact key names observed in the Pangolin Integration API.
const KEY_EXACT = new Set<string>(["newtSecret"]);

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
  if (KEY_EXACT.has(key)) return true;
  return KEY_PATTERNS.some((re) => re.test(key));
}

export const REDACTED = "***REDACTED***";

const FREE_TEXT_CANDIDATE = /[A-Za-z0-9+/_\-=.]{16,}/g;

/**
 * Redact secret-looking tokens from free text (e.g. upstream error messages
 * that echo parts of an API key). Applies the same heuristic as the value
 * check in redactDeep: long restricted-charset tokens with both letters and
 * digits are replaced.
 */
export function redactString(text: string): string {
  return text.replace(FREE_TEXT_CANDIDATE, (candidate) =>
    looksLikeSecretValue(candidate, 16) ? REDACTED : candidate,
  );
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
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (isSecretKey(key) && val !== null && val !== undefined && val !== "") {
        out[key] = REDACTED;
      } else {
        out[key] = redactDeep(val);
      }
    }
    return out;
  }
  if (typeof value === "string" && looksLikeSecretValue(value, 32)) {
    return REDACTED;
  }
  return value;
}

import { isAllowedPath } from "./allowlist.js";
import { isBlockedPath, normalizePath } from "./blocklist.js";
import { redactDeep, redactString } from "./redaction.js";

export class PangolinClientError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "PangolinClientError";
  }
}

/**
 * Mount point of the Pangolin Integration API (the vendored spec's
 * `servers[0].url`). Spec paths, tool paths and the allowlist are all
 * relative to it; PANGOLIN_API_URL is scheme://host[:port] only.
 */
export const API_PREFIX = "/v1";

export type QueryValue = string | number | boolean | undefined;

// No '%': percent-encoding could hide a blocked path from the blocklist
// (e.g. /api%2Dkeys) while the upstream router decodes it.
const PATH_CHARSET = /^\/[A-Za-z0-9\-_/.]*$/;

/**
 * Validate a caller-supplied API path before it is used in a request.
 * Must be an absolute path from the Pangolin Integration API, limited to a
 * safe charset, must not be on the secret blocklist, and must match a GET
 * endpoint documented in the vendored spec (allowlist).
 */
export function validatePath(path: string): string {
  if (!path.startsWith("/")) {
    throw new PangolinClientError(
      `path must be an absolute API path starting with '/', got: ${path}`,
      400,
    );
  }
  if (!PATH_CHARSET.test(path)) {
    throw new PangolinClientError(
      `path contains characters outside the allowed set: ${path}`,
      400,
    );
  }
  if (path.includes("..")) {
    throw new PangolinClientError("path must not contain '..'", 400);
  }
  if (isBlockedPath(path)) {
    throw new PangolinClientError(
      `path '${normalizePath(path)}' is blocked: it is known or suspected to return secret material`,
      403,
    );
  }
  if (!isAllowedPath(path)) {
    throw new PangolinClientError(
      `path '${normalizePath(path)}' is not a documented read-only endpoint of the Pangolin Integration API (allowlist generated from the vendored spec)`,
      403,
    );
  }
  return path;
}

export function buildUrl(
  baseUrl: string,
  path: string,
  query?: Record<string, QueryValue>,
): string {
  const url = new URL(path, baseUrl);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined) {
        url.searchParams.set(key, String(value));
      }
    }
  }
  return url.toString();
}

/**
 * Perform a GET request against the Pangolin Integration API and return the
 * parsed JSON body with all secret material redacted. GET-only by
 * construction: there is no code path that can issue a write.
 */
export async function pangolinGet(
  baseUrl: string,
  apiKey: string,
  path: string,
  query?: Record<string, QueryValue>,
  timeoutMs = 15_000,
): Promise<unknown> {
  const validated = validatePath(path);
  const url = buildUrl(baseUrl, API_PREFIX + validated, query);

  let response: Response;
  try {
    response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    throw new PangolinClientError(
      `request to Pangolin API failed: ${redactString(String(error))}`,
      502,
    );
  }

  const bodyText = await response.text();
  let body: unknown;
  try {
    body = bodyText === "" ? null : JSON.parse(bodyText);
  } catch {
    throw new PangolinClientError(
      `Pangolin API returned non-JSON response with status ${response.status}`,
      502,
    );
  }

  if (!response.ok) {
    const message: string =
      body !== null &&
      typeof body === "object" &&
      "message" in body &&
      typeof (body as Record<string, unknown>).message === "string"
        ? ((body as Record<string, unknown>).message as string)
        : `Pangolin API responded with status ${response.status}`;
    throw new PangolinClientError(
      `HTTP ${response.status}: ${redactString(message)}`,
      response.status,
    );
  }

  return redactDeep(body);
}

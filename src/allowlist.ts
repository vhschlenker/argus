import { ALLOWED_GET_PATHS } from "./allowlist.generated.js";
import { normalizePath } from "./blocklist.js";

/**
 * Allowlist of documented read-only endpoints, generated from the vendored
 * Pangolin spec (see scripts/gen-allowlist.ts). A path the spec does not
 * document as a GET, e.g. one added by a newer Pangolin release, is refused
 * until the spec is regenerated and the diff reviewed — fail closed, unlike
 * the blocklist, which only stops endpoints already known to be dangerous.
 *
 * Templates compile to anchored regexes; each {param} matches exactly one
 * path segment. Matching is case-insensitive against the normalized path,
 * mirroring Pangolin's case-insensitive router.
 */
function compileTemplate(template: string): RegExp {
  const pattern = template
    .split(/(\{[^}]+\})/)
    .map((part) =>
      part.startsWith("{") ? "[^/]+" : part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
    )
    .join("");
  return new RegExp(`^${pattern}$`, "i");
}

const ALLOWED: RegExp[] = ALLOWED_GET_PATHS.map(compileTemplate);

export function isAllowedPath(path: string): boolean {
  const normalized = normalizePath(path);
  return ALLOWED.some((re) => re.test(normalized));
}

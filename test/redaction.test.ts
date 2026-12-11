import { describe, expect, it } from "vitest";
import { redactDeep, redactString, REDACTED } from "../src/redaction.js";

describe("redactDeep", () => {
  it("redacts values under secret-indicating keys", () => {
    const input = {
      siteId: 1,
      name: "vps-1",
      newtSecret: "abc123SUPERSECRETxyz",
      auth: { password: "hunter2", token: "tok_123", apiKey: "key_123" },
    };
    const out = redactDeep(input) as Record<string, unknown>;
    expect(out.siteId).toBe(1);
    expect(out.newtSecret).toBe(REDACTED);
    expect((out.auth as Record<string, unknown>).password).toBe(REDACTED);
    expect((out.auth as Record<string, unknown>).token).toBe(REDACTED);
    expect((out.auth as Record<string, unknown>).apiKey).toBe(REDACTED);
  });

  it("redacts camelCase token compound keys", () => {
    const input = {
      accessToken: "abc",
      refreshToken: "def",
      sessionToken: "ghi",
      idToken: "jkl",
    };
    const out = redactDeep(input) as Record<string, unknown>;
    expect(out.accessToken).toBe(REDACTED);
    expect(out.refreshToken).toBe(REDACTED);
    expect(out.sessionToken).toBe(REDACTED);
    expect(out.idToken).toBe(REDACTED);
  });

  it("keeps non-secret keys intact", () => {
    const input = {
      roleId: 3,
      name: "admin",
      description: "Built-in admin role",
      isAdmin: true,
    };
    expect(redactDeep(input)).toEqual(input);
  });

  it("redacts high-entropy string values regardless of key", () => {
    const input = { note: "kX9mP2qLwRtY5bN8cZ3vF7hJ1dG4sA6u" };
    const out = redactDeep(input) as Record<string, unknown>;
    expect(out.note).toBe(REDACTED);
  });

  it("does not redact long plain words or short strings", () => {
    const input = {
      sentence: "thisisaverylongsentencewithoutdigitsandspaces",
      id: 42,
      short: "abc123",
    };
    expect(redactDeep(input)).toEqual(input);
  });

  it("walks arrays and nested objects", () => {
    const input = {
      data: {
        sites: [{ name: "vps-1", newtSecret: "s" }, { name: "vps-2", secret: "t" }],
      },
    };
    const out = redactDeep(input) as typeof input;
    expect(out.data.sites[0]!.name).toBe("vps-1");
    expect(out.data.sites[0]!.newtSecret).toBe(REDACTED);
    expect(out.data.sites[1]!.secret).toBe(REDACTED);
  });

  it("handles null and primitives", () => {
    expect(redactDeep(null)).toBeNull();
    expect(redactDeep(7)).toBe(7);
    expect(redactDeep("plain")).toBe("plain");
  });

  // Shapes taken from specs/pangolin-openapi.json.
  it("redacts header values in name/value lists (requestHeaders, hcHeaders)", () => {
    const input = {
      requestHeaders: [
        { name: "Authorization", value: "Basic YWRtaW46aHVudGVyMg==" },
        { name: "X-Upstream", value: "short" },
      ],
      targets: [{ hcHeaders: [{ name: "X-Api-Key", value: "abc" }] }],
    };
    const out = redactDeep(input) as typeof input;
    expect(out.requestHeaders[0]!.name).toBe("Authorization");
    expect(out.requestHeaders[0]!.value).toBe(REDACTED);
    expect(out.requestHeaders[1]!.value).toBe(REDACTED);
    expect(out.targets[0]!.hcHeaders[0]!.value).toBe(REDACTED);
  });

  it("redacts {key, value} webhook headers, custom header values and webhook URLs", () => {
    const input = {
      webhookActions: [
        {
          webhookActionId: 1,
          enabled: true,
          webhookUrl: "https://hooks.slack.com/services/T000/B000/XXXX",
          config: {
            customHeaderName: "X-Auth",
            customHeaderValue: "letmein",
            headers: [{ key: "X-Token", value: "t" }],
          },
        },
      ],
    };
    const out = redactDeep(input) as typeof input;
    const action = out.webhookActions[0]!;
    expect(action.enabled).toBe(true);
    expect(action.webhookUrl).toBe(REDACTED);
    expect(action.config.customHeaderName).toBe("X-Auth");
    expect(action.config.customHeaderValue).toBe(REDACTED);
    expect(action.config.headers[0]!.value).toBe(REDACTED);
  });

  it("redacts inside JSON-encoded string fields (request log headers, configs)", () => {
    const input = {
      headers: JSON.stringify({ cookie: "p_session=abc", "user-agent": "curl/8" }),
      config: JSON.stringify({ hecToken: "x", url: "https://splunk.local" }),
      apiConfig: JSON.stringify({ clientId: "argus", clientSecret: "s" }),
    };
    const out = redactDeep(input) as Record<string, string>;
    expect(JSON.parse(out.headers!)).toEqual({ cookie: REDACTED, "user-agent": "curl/8" });
    expect(JSON.parse(out.config!)).toEqual({ hecToken: REDACTED, url: "https://splunk.local" });
    expect(JSON.parse(out.apiConfig!)).toEqual({ clientId: "argus", clientSecret: REDACTED });
  });

  it("redacts pincode fields", () => {
    const out = redactDeep({ pincode: "482913", pincodeId: 4 }) as Record<string, unknown>;
    expect(out.pincode).toBe(REDACTED);
  });

  it("keeps audit-relevant auth metadata readable", () => {
    const input = { authMethod: "sso", headerAuth: { id: 2, extendedCompability: false } };
    expect(redactDeep(input)).toEqual(input);
  });

  it("keeps domains, IPs and timestamps readable", () => {
    const input = {
      fullDomain: "nextcloud.home.example.com",
      ip: "192.168.1.20",
      ts: "2026-12-10T18:45:21.088Z",
      niceId: "fluffy-otter-42",
    };
    expect(redactDeep(input)).toEqual(input);
  });
});

describe("identifier fields", () => {
  it("keeps user-chosen identifiers with digits readable", () => {
    const input = {
      orgId: "homelab-2024-main",
      niceId: "warehouse-west-2",
      name: "nas-backup-2024-q1",
      siteId: 8723,
      newtId: "se897rmyjvamy5q",
      domainId: "pg3i1k4lhibhl3i",
      customHeaderName: "X-Forwarded-User-2024",
      alias: "db-replica-2024.internal",
      subdomain: "grafana-2024-prod-01",
      fullDomain: "grafana-2024-prod-01.home.example.com",
    };
    expect(redactDeep(input)).toEqual(input);
  });

  it("still applies key-name rules to identifier-shaped keys", () => {
    const out = redactDeep({ accessTokenId: "x", secretName: "y", apiKeyId: "z" }) as Record<string, unknown>;
    expect(out.accessTokenId).toBe(REDACTED);
    expect(out.secretName).toBe(REDACTED);
    expect(out.apiKeyId).toBe(REDACTED);
  });

  it("keeps share-link metadata but redacts the token hash and ID inside accessTokens", () => {
    const out = redactDeep({
      accessTokens: [
        { accessTokenId: "tok_1", tokenHash: "a".repeat(64), title: "for bob", expiresAt: null, resourceName: "wiki" },
      ],
    }) as { accessTokens: Array<Record<string, unknown>> };
    expect(out.accessTokens[0]).toEqual({
      accessTokenId: REDACTED,
      tokenHash: REDACTED,
      title: "for bob",
      expiresAt: null,
      resourceName: "wiki",
    });
  });

  it("still redacts a scalar or object under accessTokens whole", () => {
    expect(redactDeep({ accessTokens: "abc" })).toEqual({ accessTokens: REDACTED });
    expect(redactDeep({ accessTokens: { a: 1 } })).toEqual({ accessTokens: REDACTED });
  });

  it("does not exempt non-identifier keys that merely contain 'id' or 'name'", () => {
    const token = "kX9mP2qLwRtY5bN8cZ3vF7hJ1dG4sA6u";
    const out = redactDeep({ hidden: token, rename: token, ideal: token }) as Record<string, unknown>;
    expect(out.hidden).toBe(REDACTED);
    expect(out.rename).toBe(REDACTED);
    expect(out.ideal).toBe(REDACTED);
  });

  it("keeps the name but redacts the value in header pairs", () => {
    const out = redactDeep([{ name: "X-Auth-2024-Token-Header", value: "v" }]) as Array<Record<string, unknown>>;
    expect(out[0]!.name).toBe("X-Auth-2024-Token-Header");
    expect(out[0]!.value).toBe(REDACTED);
  });

  it("matches the Pangolin docs' create-site response: only the secret is hidden", () => {
    const site = {
      siteId: 8723,
      niceId: "quiet-lerista-labialis",
      name: "My Site",
      type: "newt",
      online: false,
      address: "100.90.128.0/24",
      newtId: "se897rmyjvamy5q",
      secret: "ystsahnvqetgx1fhn2udylq0zqgv611zbfp6ya3jvfrprn7q",
    };
    expect(redactDeep(site)).toEqual({ ...site, secret: REDACTED });
  });
});

describe("redactString", () => {
  it("redacts credentials after auth schemes", () => {
    expect(redactString("Authorization: Bearer abc.def")).toBe(`Authorization: Bearer ${REDACTED}`);
    expect(redactString("Basic dXNlcjpwYXNz")).toBe(`Basic ${REDACTED}`);
  });

  it("redacts URL userinfo and secret query parameters", () => {
    expect(redactString("https://admin:hunter2@nas.local/x")).toBe(
      `https://${REDACTED}@nas.local/x`,
    );
    expect(redactString("https://h/cb?token=abc&page=2")).toBe(`https://h/cb?token=${REDACTED}&page=2`);
    expect(redactString("https://h/x?api_key=abc")).toBe(`https://h/x?api_key=${REDACTED}`);
  });

  it("redacts long mixed tokens embedded in text", () => {
    expect(redactString("failed with sk-1234567890abcdef here")).toBe(`failed with ${REDACTED} here`);
  });
});

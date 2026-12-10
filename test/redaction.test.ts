import { describe, expect, it } from "vitest";
import { redactDeep, REDACTED } from "../src/redaction.js";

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
});

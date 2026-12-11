import { spawn } from "node:child_process";
import { closeSync, fstatSync, mkdtempSync, openSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createDefaultCatalog, Role } from "@truenas/mcp-base";
import {
  buildTrueNasConfig,
  checkGatewayKey,
  ConfigError,
  DEFAULT_USERNAME,
  EXCLUDED_TOOLS,
  TRUENAS_TOOLS,
  writeTrueNasConfig,
} from "../src/truenas-config.js";

const KEY = "1-dummy-api-key";
const base = { TRUENAS_URL: "https://nas.example.com", TRUENAS_API_KEY: KEY };

describe("buildTrueNasConfig", () => {
  it("builds a read-only, key-free config from TRUENAS_URL", () => {
    const config = buildTrueNasConfig(base);
    expect(config).toEqual({
      systems: [
        {
          name: "truenas",
          host: "nas.example.com",
          username: DEFAULT_USERNAME,
          apiKeyEnv: "TRUENAS_API_KEY",
        },
      ],
      readOnly: true,
      tools: [...TRUENAS_TOOLS],
    });
    expect(JSON.stringify(config)).not.toContain(KEY);
  });

  it("keeps ports and brackets IPv6 hosts", () => {
    expect(buildTrueNasConfig({ ...base, TRUENAS_URL: "https://10.0.0.5:8443" }).systems[0]!.host).toBe(
      "10.0.0.5:8443",
    );
    expect(buildTrueNasConfig({ ...base, TRUENAS_URL: "https://[2001:db8::1]/" }).systems[0]!.host).toBe(
      "[2001:db8::1]",
    );
  });

  it("takes username and TLS fingerprint overrides", () => {
    const fp = "AB:".repeat(31) + "CD";
    const system = buildTrueNasConfig({ ...base, TRUENAS_USERNAME: "auditor", TRUENAS_TLS_FINGERPRINT: fp })
      .systems[0]!;
    expect(system.username).toBe("auditor");
    expect(system.tlsFingerprint).toBe(fp);
  });

  it("accepts the openssl output line verbatim (both OpenSSL spellings)", () => {
    // Real output of: openssl x509 -noout -fingerprint -sha256
    const hex = "56:98:69:96:43:6E:5E:FD:8E:93:55:47:9C:92:C9:7A:C3:A5:C1:D2:56:99:78:32:39:67:4C:B4:4D:0C:52:20";
    for (const line of [`sha256 Fingerprint=${hex}`, `SHA256 Fingerprint=${hex}`, hex]) {
      expect(buildTrueNasConfig({ ...base, TRUENAS_TLS_FINGERPRINT: line }).systems[0]!.tlsFingerprint).toBe(hex);
    }
  });

  it("treats empty optional variables as unset (compose ${VAR:-} yields empty)", () => {
    const system = buildTrueNasConfig({ ...base, TRUENAS_USERNAME: "", TRUENAS_TLS_FINGERPRINT: "" }).systems[0]!;
    expect(system.username).toBe(DEFAULT_USERNAME);
    expect(system.tlsFingerprint).toBeUndefined();
  });

  it.each([
    [{ TRUENAS_API_KEY: KEY }, /TRUENAS_URL is not set/],
    [{ ...base, TRUENAS_URL: "http://nas.example.com" }, /must use https/],
    [{ ...base, TRUENAS_URL: "nas.example.com" }, /not a valid URL|must use https/],
    [{ ...base, TRUENAS_URL: "https://nas.example.com/api" }, /host\[:port\] only/],
    [{ ...base, TRUENAS_URL: "https://user:pw@nas.example.com" }, /host\[:port\] only/],
    [{ TRUENAS_URL: "https://nas.example.com" }, /TRUENAS_API_KEY is not set/],
    [{ ...base, TRUENAS_TLS_FINGERPRINT: "not-a-fingerprint" }, /SHA-256 fingerprint/],
  ])("rejects %j", (env, message) => {
    expect(() => buildTrueNasConfig(env)).toThrow(ConfigError);
    expect(() => buildTrueNasConfig(env)).toThrow(message);
  });
});

describe("checkGatewayKey", () => {
  it("accepts a strong key", () => {
    expect(() => checkGatewayKey({ SUPERGATEWAY_API_KEY: "3f".repeat(32) })).not.toThrow();
  });

  it.each([
    [{}, /not set/],
    [{ SUPERGATEWAY_API_KEY: "  " }, /not set/],
    [{ SUPERGATEWAY_API_KEY: "short" }, /shorter than 32/],
    [{ SUPERGATEWAY_API_KEY: "__GENERATE_WITH_openssl_rand_hex_32__" }, /PLACEHOLDER/],
  ])("refuses %j", (env, message) => {
    expect(() => checkGatewayKey(env)).toThrow(ConfigError);
    expect(() => checkGatewayKey(env)).toThrow(message);
  });
});

describe("tool allowlist", () => {
  const catalog = createDefaultCatalog().list(Role.Full);
  const readOnlyNames = catalog.filter((t) => !t.mutating).map((t) => t.name).sort();

  it("covers every read-only tool of the installed @truenas/mcp exactly once (allowed or excluded)", () => {
    // Fails after an upgrade that adds, renames or removes tools: review the
    // new tool's description, then add it to TRUENAS_TOOLS or EXCLUDED_TOOLS.
    expect([...TRUENAS_TOOLS, ...Object.keys(EXCLUDED_TOOLS)].sort()).toEqual(readOnlyNames);
    expect(new Set(TRUENAS_TOOLS).size).toBe(TRUENAS_TOOLS.length);
  });

  it("contains no mutating tool and none of the excluded ones", () => {
    const mutating = new Set(catalog.filter((t) => t.mutating).map((t) => t.name));
    for (const name of TRUENAS_TOOLS) {
      expect(mutating.has(name), name).toBe(false);
      expect(name in EXCLUDED_TOOLS, name).toBe(false);
    }
  });
});

describe("generated config against the real truenas-mcp", () => {
  it("is accepted and serves exactly the allowlisted tools", async () => {
    const dir = mkdtempSync(join(tmpdir(), "argus-truenas-"));
    const env = {
      ...base,
      // Unresolvable on purpose: truenas-mcp still starts, serving no system.
      TRUENAS_URL: "https://truenas.invalid",
      TRUENAS_MCP_CONFIG: join(dir, "config.json"),
    };
    const { path } = writeTrueNasConfig(env);
    // One file descriptor for both checks (no stat-then-read race; CodeQL js/file-system-race).
    const fd = openSync(path, "r");
    try {
      expect(fstatSync(fd).mode & 0o777).toBe(0o600);
      expect(readFileSync(fd, "utf8")).not.toContain(KEY);
    } finally {
      closeSync(fd);
    }

    const child = spawn(process.execPath, ["node_modules/.bin/truenas-mcp"], {
      env: { PATH: process.env.PATH, HOME: dir, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString()));
    const send = (msg: object) => child.stdin.write(`${JSON.stringify(msg)}\n`);
    send({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "0" } },
    });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
    send({ jsonrpc: "2.0", id: 2, method: "tools/list" });

    const toolsList = await new Promise<{ tools: Array<{ name: string }> }>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no tools/list answer; stderr: ${stderr}`)), 15_000);
      child.stdout.on("data", () => {
        // Responses are newline-delimited and arrive in chunks: only parse
        // complete lines (the segment after the last newline is partial).
        const complete = stdout.split("\n").slice(0, -1);
        for (const line of complete.filter(Boolean)) {
          const msg = JSON.parse(line) as { id?: number; result?: { tools: Array<{ name: string }> } };
          if (msg.id === 2 && msg.result) {
            clearTimeout(timer);
            resolve(msg.result);
          }
        }
      });
      child.on("exit", (code) => reject(new Error(`truenas-mcp exited ${code}; stderr: ${stderr}`)));
    });
    child.kill();

    expect(toolsList.tools.map((t) => t.name).sort()).toEqual([...TRUENAS_TOOLS].sort());
    expect(stderr).not.toContain(KEY);
  }, 20_000);
});

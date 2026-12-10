#!/usr/bin/env node
/**
 * Verify that a .env file (or .env.example) satisfies everything the
 * docker-compose file requires, and that compose and the source code agree
 * on variable names. Run on the deployment host before docker compose up:
 *
 *   node scripts/verify-env.mjs [path-to-.env]
 *
 * Exit code 0 = env is consistent and complete.
 */
import { readFile } from "node:fs/promises";

const envPath = process.argv[2] ?? ".env";
const composePath = process.argv[3] ?? "docker-compose.yml";

function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exit(1);
}

const compose = await readFile(composePath, "utf8").catch(() =>
  fail(`cannot read ${composePath}`),
);

// All ${VAR}, ${VAR:-default} and ${VAR:?message} references in the compose file.
const required = new Set();
const optional = new Set();
for (const match of compose.matchAll(/\$\{([A-Z0-9_]+)(:[?}-][^}]*)?\}/g)) {
  const [, name, modifier] = match;
  // ${VAR:?msg} -> required, ${VAR:-default} or ${VAR} -> optional.
  if (modifier?.startsWith(":?")) required.add(name);
  else optional.add(name);
}

// Variables the source code reads directly from the environment.
const sources = ["src/index.ts", "src/config.ts", "src/blocklist.ts"];
let codeEnv = [];
for (const file of sources) {
  const code = await readFile(file, "utf8").catch(() => "");
  for (const m of code.matchAll(/process\.env\.([A-Z0-9_]+)/g)) {
    codeEnv.push(m[1]);
  }
}
codeEnv = [...new Set(codeEnv)];

const env = await readFile(envPath, "utf8").catch(() =>
  fail(`cannot read ${envPath} — copy .env.example to .env and fill it in`),
);
const values = new Map();
for (const line of env.split("\n")) {
  const trimmed = line.trim();
  if (trimmed === "" || trimmed.startsWith("#")) continue;
  const eq = trimmed.indexOf("=");
  if (eq === -1) continue;
  values.set(trimmed.slice(0, eq), trimmed.slice(eq + 1));
}

let errors = 0;

for (const name of required) {
  if (!values.has(name) || values.get(name) === "") {
    console.error(`MISSING: ${name} is required by docker-compose.yml but not set in ${envPath}`);
    errors++;
  }
}
for (const name of optional) {
  if (!values.has(name)) {
    console.log(`note: ${name} not set, compose default applies`);
  }
}
for (const name of codeEnv) {
  if (!required.has(name) && !optional.has(name) && !values.has(name)) {
    console.log(
      `note: ${name} is not set anywhere; the source code default applies`,
    );
  }
}
for (const name of values.keys()) {
  if (!required.has(name) && !optional.has(name)) {
    console.log(`note: ${name} is set in ${envPath} but not referenced by compose`);
  }
}

// Heuristic checks for common mistakes.
if (values.get("PANGOLIN_API_URL")?.startsWith("http://")) {
  console.error("SUSPECT: PANGOLIN_API_URL should be https");
  errors++;
}
if (values.get("TRUENAS_URL")?.startsWith("http://")) {
  console.error(
    "SUSPECT: TRUENAS_URL should be https — TrueNAS revokes API keys sent over plain HTTP",
  );
  errors++;
}
// Same format rule as src/truenas-config.ts, which refuses to start on it.
const fingerprint = (values.get("TRUENAS_TLS_FINGERPRINT") ?? "").replace(/^sha256 fingerprint=/i, "");
if (fingerprint === "") {
  console.log(
    "note: TRUENAS_TLS_FINGERPRINT is empty: fine for a CA-signed NAS certificate, but TrueNAS's default certificate is self-signed and will be refused (see .env.example for how to read the fingerprint)",
  );
} else if (!/^([0-9a-f]{2}:?){31}[0-9a-f]{2}$/i.test(fingerprint)) {
  console.error("INVALID: TRUENAS_TLS_FINGERPRINT must be a SHA-256 fingerprint: 64 hex digits, colons optional");
  errors++;
}

// Same rule as weakTokenReason in src/config.ts. pangolin-audit enforces it
// at startup; supergateway cannot, so this is the only check for
// TRUENAS_AUDIT_TOKEN on the .env path.
for (const name of ["AUDIT_TOKEN", "TRUENAS_AUDIT_TOKEN"]) {
  const token = values.get(name);
  if (!token) continue;
  if (/^__.*__$/.test(token)) {
    console.error(`WEAK: ${name} is still a __PLACEHOLDER__ from the example file`);
    errors++;
  } else if (token.length < 32) {
    console.error(`WEAK: ${name} is shorter than 32 characters (generate one with: openssl rand -hex 32)`);
    errors++;
  }
}
if (
  values.get("AUDIT_TOKEN") &&
  values.get("TRUENAS_AUDIT_TOKEN") &&
  values.get("AUDIT_TOKEN") === values.get("TRUENAS_AUDIT_TOKEN")
) {
  console.log("note: AUDIT_TOKEN and TRUENAS_AUDIT_TOKEN are identical; distinct tokens isolate the two endpoints");
}

if (errors > 0) {
  console.error(`\n${errors} problem(s) found.`);
  process.exit(1);
}
console.log(
  `\nOK: ${envPath} satisfies ${composePath} (required: ${[...required].join(", ") || "none"}).`,
);
console.log(
  "On-box next steps: check the network name with 'docker network ls | grep openwebui', then 'docker compose up -d --build'.",
);

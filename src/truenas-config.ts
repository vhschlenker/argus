/**
 * Generates the @truenas/mcp config file from environment variables, then
 * exits. Run by the truenas-mcp compose service before supergateway starts:
 *
 *   node dist/truenas-config.js && exec supergateway --stdio truenas-mcp ...
 *
 * @truenas/mcp 0.1.8 reads its systems ONLY from a JSON config file
 * (TRUENAS_MCP_CONFIG); it ignores TRUENAS_URL / TRUENAS_API_KEY. The file
 * written here holds no secret: the API key stays in the environment and the
 * file names the variable (apiKeyEnv).
 *
 * Environment:
 *   TRUENAS_URL              required, https://host[:port], no path
 *   TRUENAS_API_KEY          required (read by truenas-mcp, only checked here)
 *   TRUENAS_TLS_FINGERPRINT  optional SHA-256 pin for a self-signed cert
 *   TRUENAS_MCP_CONFIG       output path (default /tmp/truenas-mcp/config.json)
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { weakTokenReason } from "./config.js";

/** Name the LLM uses for the system in tool calls. */
const SYSTEM_NAME = "truenas";
/** User the API key belongs to. Fixed, not configurable: serverInstructions
 * (src/tools.ts) tells the model to ignore this user's logins as argus's own. */
export const DEFAULT_USERNAME = "audit-ro";
const DEFAULT_CONFIG_PATH = "/tmp/truenas-mcp/config.json";

/**
 * Read-only tools offered to the LLM: every non-mutating tool of
 * @truenas/mcp 0.1.8 that answers a security-audit question (exposure,
 * access and identity, hardening, patch level, audit/detection, backup and
 * integrity, anomalies), i.e. all except EXCLUDED_TOOLS. A committed list,
 * not computed at runtime, so an upgrade cannot silently add tools:
 * test/truenas-config.test.ts fails until new catalog entries are reviewed
 * and added here or excluded. Each tool definition is sent to the model on
 * every request (all 66 read tools ≈ 58k tokens, these 51 ≈ 45k), so
 * usefulness matters.
 */
export const TRUENAS_TOOLS: readonly string[] = [
  "alert_settings",
  "alerts_list",
  "app_config",
  "apps_list",
  "apps_update_summary",
  "audit_config",
  "audit_log_query",
  "automated_tasks_list",
  "boot_pool_status",
  "certificates_list",
  "cloud_credentials_list",
  "cloudsync_tasks_list",
  "container_list",
  "dataset_permissions",
  "directory_services_status",
  "disks_list",
  "fleet_compliance_report",
  "iscsi_list",
  "network_config",
  "network_interfaces",
  "nfs_clients",
  "nvmeof_list",
  "pool_scrub_tasks_list",
  "privileges_list",
  "replication_status",
  "replication_topology",
  "reporting_app_vm_usage",
  "reporting_utilisation",
  "security_config",
  "services_status",
  "share_access",
  "shares_list",
  "smb_clients",
  "snapshot_tasks_list",
  "snapshots_list",
  "storage_list_datasets",
  "storage_pool_status",
  "storage_pool_topology",
  "storage_scrub_history",
  "system_general_config",
  "system_health_report",
  "system_info",
  "system_ntp_status",
  "system_reboot_info",
  "system_update_status",
  "systems_connection_status",
  "tasks_recent_runs",
  "users_list",
  "vm_devices",
  "vm_guest_addresses",
  "vms_list",
];

/**
 * Read-only tools not offered, each with its reason (checked against the
 * tool's own description in @truenas/mcp-base). "secret risk": raw text no
 * code filters. "not audit-relevant": capacity, performance, hardware or
 * helper tools that answer no security question; re-add one by moving it to
 * TRUENAS_TOOLS.
 */
export const EXCLUDED_TOOLS: Readonly<Record<string, string>> = {
  app_logs: "secret risk: application log output passed through as written; can contain credentials",
  vm_logs: "secret risk: raw VM log file; hypervisor logs can carry the launch command line incl. display passwords",
  vm_console_read: "secret risk: raw serial console output; keep:true also leaves a background attach that may block the web UI console",
  app_catalog_details: "not audit-relevant: apps that could be installed, not installed ones",
  app_engine_status: "not audit-relevant: container engine up/down (apps_list shows app states)",
  datasets_quota_report: "not audit-relevant: capacity planning",
  disks_temperature: "not audit-relevant: hardware environmentals (system_health_report covers faults)",
  fc_list: "not audit-relevant: Fibre Channel needs dedicated HBAs, not IP-reachable",
  fleet_health_rollup: "not audit-relevant: multi-system rollup; one system here, system_health_report covers it",
  ha_status: "not audit-relevant: enterprise HA pairs; single node is the normal case",
  iso_download_status: "not audit-relevant: follows iso_download, a mutating tool readOnly removes",
  pool_resilver_config: "not audit-relevant: resilver I/O priority tuning",
  pool_resilver_status: "not audit-relevant: resilver progress (system_health_report covers degraded pools)",
  reporting_disk_io: "not audit-relevant: disk performance metrics",
  reporting_space_trends: "not audit-relevant: capacity trends",
  system_dataset_config: "not audit-relevant: system dataset placement",
  ups_config: "not audit-relevant: UPS power handling",
  vm_memory: "not audit-relevant: VM memory capacity",
};

export interface TrueNasMcpConfig {
  systems: Array<{
    name: string;
    host: string;
    username: string;
    apiKeyEnv: string;
    tlsFingerprint?: string;
  }>;
  readOnly: true;
  tools: string[];
}

export class ConfigError extends Error {}

const FINGERPRINT = /^([0-9a-f]{2}:?){31}[0-9a-f]{2}$/i;

function nonEmpty(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const value = env[name]?.trim();
  return value ? value : undefined;
}

export function buildTrueNasConfig(env: NodeJS.ProcessEnv): TrueNasMcpConfig {
  const rawUrl = nonEmpty(env, "TRUENAS_URL");
  if (!rawUrl) throw new ConfigError("TRUENAS_URL is not set");
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new ConfigError(`TRUENAS_URL is not a valid URL: ${rawUrl}`);
  }
  if (url.protocol !== "https:") {
    throw new ConfigError(
      `TRUENAS_URL must use https (TrueNAS revokes API keys sent over plain HTTP), got: ${url.protocol}`,
    );
  }
  if (url.pathname !== "/" || url.search || url.hash || url.username || url.password) {
    throw new ConfigError(`TRUENAS_URL must be https://host[:port] only, got: ${rawUrl}`);
  }
  if (!nonEmpty(env, "TRUENAS_API_KEY")) {
    throw new ConfigError("TRUENAS_API_KEY is not set");
  }

  const system: TrueNasMcpConfig["systems"][number] = {
    name: SYSTEM_NAME,
    // url.host is host[:port] with IPv6 already bracketed, as truenas-mcp wants.
    host: url.host,
    username: DEFAULT_USERNAME,
    apiKeyEnv: "TRUENAS_API_KEY",
  };
  // Accept the line `openssl x509 -fingerprint -sha256` prints as-is
  // ("sha256 Fingerprint=AB:CD:..."; older OpenSSL: "SHA256 Fingerprint=").
  const fingerprint = nonEmpty(env, "TRUENAS_TLS_FINGERPRINT")?.replace(/^sha256 fingerprint=/i, "");
  if (fingerprint) {
    if (!FINGERPRINT.test(fingerprint)) {
      throw new ConfigError(
        "TRUENAS_TLS_FINGERPRINT must be a SHA-256 fingerprint: 64 hex digits, colons optional",
      );
    }
    system.tlsFingerprint = fingerprint;
  }

  return { systems: [system], readOnly: true, tools: [...TRUENAS_TOOLS] };
}

export function writeTrueNasConfig(env: NodeJS.ProcessEnv): { path: string; config: TrueNasMcpConfig } {
  const path = nonEmpty(env, "TRUENAS_MCP_CONFIG") ?? DEFAULT_CONFIG_PATH;
  const config = buildTrueNasConfig(env);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  // 0600 although it holds no secret: truenas-mcp warns on broader modes.
  writeFileSync(path, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  return { path, config };
}

/**
 * supergateway runs WITHOUT authentication when SUPERGATEWAY_API_KEY is unset
 * (it only warns). Docker compose guards that with `:?`, but other launch
 * paths (TrueNAS Custom App with env_file) don't, so refuse here: missing,
 * short or placeholder keys stop the container before the gateway starts.
 */
export function checkGatewayKey(env: NodeJS.ProcessEnv): void {
  const key = nonEmpty(env, "SUPERGATEWAY_API_KEY");
  if (!key) throw new ConfigError("SUPERGATEWAY_API_KEY is not set (the gateway would run without authentication)");
  const weak = weakTokenReason(key);
  if (weak) throw new ConfigError(`SUPERGATEWAY_API_KEY ${weak}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    checkGatewayKey(process.env);
    const { path, config } = writeTrueNasConfig(process.env);
    const system = config.systems[0]!;
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        event: "truenas_config_written",
        path,
        host: system.host,
        username: system.username,
        tlsPinned: system.tlsFingerprint !== undefined,
        readOnly: config.readOnly,
        tools: config.tools.length,
      }),
    );
  } catch (error) {
    const message = error instanceof ConfigError ? error.message : String(error);
    console.error(`truenas-config: refusing to start, ${message}`);
    process.exit(1);
  }
}

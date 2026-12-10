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
 *   TRUENAS_USERNAME         user the API key belongs to (default audit-ro)
 *   TRUENAS_TLS_FINGERPRINT  optional SHA-256 pin for a self-signed cert
 *   TRUENAS_MCP_CONFIG       output path (default /tmp/truenas-mcp/config.json)
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

/** Name the LLM uses for the system in tool calls. */
export const SYSTEM_NAME = "truenas";
export const DEFAULT_USERNAME = "audit-ro";
export const DEFAULT_CONFIG_PATH = "/tmp/truenas-mcp/config.json";

/**
 * Read-only tools offered to the LLM: every non-mutating tool of
 * @truenas/mcp 0.1.8 except EXCLUDED_TOOLS. A committed list, not computed at
 * runtime, so an upgrade cannot silently add tools: test/truenas-config.test.ts
 * fails until new catalog entries are reviewed and added here or excluded.
 */
export const TRUENAS_TOOLS: readonly string[] = [
  "alert_settings",
  "alerts_list",
  "app_catalog_details",
  "app_config",
  "app_engine_status",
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
  "datasets_quota_report",
  "directory_services_status",
  "disks_list",
  "disks_temperature",
  "fc_list",
  "fleet_compliance_report",
  "fleet_health_rollup",
  "ha_status",
  "iscsi_list",
  "iso_download_status",
  "network_config",
  "network_interfaces",
  "nfs_clients",
  "nvmeof_list",
  "pool_resilver_config",
  "pool_resilver_status",
  "pool_scrub_tasks_list",
  "privileges_list",
  "replication_status",
  "replication_topology",
  "reporting_app_vm_usage",
  "reporting_disk_io",
  "reporting_space_trends",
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
  "system_dataset_config",
  "system_general_config",
  "system_health_report",
  "system_info",
  "system_ntp_status",
  "system_reboot_info",
  "system_update_status",
  "systems_connection_status",
  "tasks_recent_runs",
  "ups_config",
  "users_list",
  "vm_devices",
  "vm_guest_addresses",
  "vm_memory",
  "vms_list",
];

/**
 * Read-only tools withheld because they return raw text no code filters
 * (each checked against the tool's own description in @truenas/mcp-base).
 */
export const EXCLUDED_TOOLS: Readonly<Record<string, string>> = {
  app_logs: "application log output passed through as written; can contain credentials",
  vm_logs: "raw VM log file; hypervisor logs can carry the launch command line incl. display passwords",
  vm_console_read: "raw serial console output; keep:true also leaves a background attach that may block the web UI console",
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
    username: nonEmpty(env, "TRUENAS_USERNAME") ?? DEFAULT_USERNAME,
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

export function writeTrueNasConfig(env: NodeJS.ProcessEnv): string {
  const path = nonEmpty(env, "TRUENAS_MCP_CONFIG") ?? DEFAULT_CONFIG_PATH;
  const config = buildTrueNasConfig(env);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  // 0600 although it holds no secret: truenas-mcp warns on broader modes.
  writeFileSync(path, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  return path;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const path = writeTrueNasConfig(process.env);
    const config = buildTrueNasConfig(process.env);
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

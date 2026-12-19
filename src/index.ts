/**
 * @vibecontrols/vibe-plugin-security
 *
 * Security lifecycle orchestrator. Owns `/api/security/*` on the agent
 * and dispatches scans to concrete providers registered in the service
 * registry under per-stage provider types (`security.secrets`,
 * `security.sbom`, `security.release`, ...). This plugin does NOT scan
 * anything itself — it normalizes results, persists findings + evidence,
 * pushes them to the backend, and gates releases via the OPA-backed
 * policy decision.
 */
import { readFileSync } from "node:fs";
import {
  createLifecycleHooks,
  provisionMetaProviders,
  TelemetryEmitter,
} from "@vibecontrols/plugin-sdk";
import type {
  HostServices,
  MetaProviderRef,
  ProfileContext,
  VibePlugin,
  VibePluginFactory,
} from "@vibecontrols/plugin-sdk/contract";

import { registerSecurityCommands } from "./commands.js";
import { SecurityManager } from "./manager.js";
import { createSecurityRoutes } from "./routes.js";

const PLUGIN_NAME = "security";
function readPackageVersion(): string {
  try {
    const pkgPath = new URL("../package.json", import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, "utf-8")) as {
      version?: unknown;
    };
    if (typeof parsed.version === "string" && parsed.version.trim()) {
      return parsed.version.trim();
    }
  } catch {
    /* fallback below if package.json is unavailable */
  }
  return "0.0.0";
}

const PLUGIN_VERSION = readPackageVersion();

/**
 * Provider packages this meta routes to + per-platform defaults. The meta —
 * not the agent — installs/loads/prereqs/elects them via `provisionProviders`.
 */
const SECURITY_PROVIDERS: ReadonlyArray<MetaProviderRef> = [
  {
    packageName: "@vibecontrols/vibe-plugin-security-secrets-pr",
    pluginName: "security-secrets-pr",
  },
  {
    packageName: "@vibecontrols/vibe-plugin-security-sbom-build",
    pluginName: "security-sbom-build",
  },
  {
    packageName: "@vibecontrols/vibe-plugin-security-release-gate",
    pluginName: "security-release-gate",
  },
];

/**
 * Per-profile state (the `SecurityManager` instance) lives in this
 * closure so concurrent profiles can't share manager or storage handles.
 */
export const createPlugin: VibePluginFactory = (_ctx: ProfileContext): VibePlugin => {
  const manager = new SecurityManager();
  const telemetry = new TelemetryEmitter(PLUGIN_NAME, PLUGIN_VERSION);

  const lifecycle = createLifecycleHooks({
    name: PLUGIN_NAME,
    telemetryEventName: "security.meta.ready",
    onInit: async (host: HostServices) => {
      await manager.init(host);
      telemetry.emit("security.manager.ready");
    },
    onShutdown: async () => {
      await manager.stop();
    },
  });

  return {
    name: PLUGIN_NAME,
    version: PLUGIN_VERSION,
    description: "Security lifecycle orchestrator — dispatches to per-stage security providers.",
    tags: ["backend", "cli", "integration"],
    cliCommand: "security",
    apiPrefix: "/api/security",
    metaProviders: SECURITY_PROVIDERS,
    provisionProviders: (hostServices: HostServices) =>
      provisionMetaProviders(hostServices, SECURITY_PROVIDERS),
    capabilities: {
      storage: "rw",
      broadcast: true,
      audit: true,
      telemetry: true,
      gateway: true,
    },
    createRoutes: () => createSecurityRoutes(manager),
    onServerStart: lifecycle.onServerStart,
    onServerStop: lifecycle.onServerStop,
    onCliSetup: (program: unknown, host: HostServices) => {
      registerSecurityCommands(program as Parameters<typeof registerSecurityCommands>[0], host);
    },
  };
};

export default createPlugin;

export { SecurityManager } from "./manager.js";
export type * from "./types.js";

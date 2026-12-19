import { describe, expect, it } from "bun:test";
import type { HostServices } from "@vibecontrols/plugin-sdk/contract";

import { SecurityManager } from "../src/manager.js";
import type { NormalizedFinding, SecurityScanResult, SecurityStage } from "../src/types.js";

function createInMemoryStorage(): NonNullable<HostServices["storage"]> {
  const data = new Map<string, unknown>();
  return {
    async get<T>(ns: string, key: string): Promise<T | null> {
      return (data.get(`${ns}:${key}`) as T | undefined) ?? null;
    },
    async set<T>(ns: string, key: string, value: T): Promise<void> {
      data.set(`${ns}:${key}`, value);
    },
    async delete(ns: string, key: string): Promise<boolean> {
      return data.delete(`${ns}:${key}`);
    },
  };
}

describe("BOFF-23508: pushSecurityScanRun finding col field mapping", () => {
  it("sends `col` (not `column`) on initial push and retry push", async () => {
    const pushedPayloads: Array<Record<string, unknown>> = [];
    const storage = createInMemoryStorage();
    const finding: NormalizedFinding = {
      fingerprint: "fp-1",
      ruleId: "SEC001",
      title: "Sample finding",
      description: "Found at line 10 col 7",
      severity: "high",
      category: "sast",
      cwe: ["CWE-79"],
      file: "src/app.ts",
      line: 10,
      column: 7,
    };

    const manager = new SecurityManager();
    const fakeHost: HostServices = {
      storage,
      workspaceQuery: async <T = unknown>(_query: string, variables?: Record<string, unknown>) => {
        pushedPayloads.push(variables ?? {});
        return {
          data: {
            pushSecurityScanRun: {
              id: "backend-run-1",
              status: "COMPLETED",
              conclusion: "PASS",
            },
          } as T,
        };
      },
    };
    await manager.init(fakeHost);

    // Exercise initial push path (`pushRunToBackend`)
    const runId = "run-initial-1";
    manager.store.insertRun({
      runId,
      vibeId: "vibe-1",
      workspaceId: "ws-1",
      repoUrl: "https://github.com/org/repo",
      commit: "abc1234",
      stage: "developer.local" as SecurityStage,
      providerName: "semgrep",
      status: "completed",
      summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      policyLevel: "warn",
      pushed: false,
    });
    const scanResult: SecurityScanResult = {
      providerName: "semgrep",
      providerVersion: "1.0.0",
      findings: [finding],
      evidence: [],
      summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      durationMs: 120,
    };

    const internal = manager as unknown as {
      pushRunToBackend: (
        id: string,
        res: SecurityScanResult,
        summary: SecurityScanResult["summary"],
        conclusion: "pass" | "warn" | "fail",
      ) => Promise<void>;
      retryUnpushed: () => Promise<void>;
    };
    await internal.pushRunToBackend(runId, scanResult, scanResult.summary, "warn");

    expect(pushedPayloads).toHaveLength(1);
    const initialInput = pushedPayloads[0]?.input as {
      findings: Array<Record<string, unknown>>;
    };
    expect(initialInput.findings).toHaveLength(1);
    expect(initialInput.findings[0]?.col).toBe(7);
    expect("column" in (initialInput.findings[0] ?? {})).toBe(false);

    // Exercise retry path (`retryUnpushed`)
    const retryRunId = "run-retry-1";
    manager.store.insertRun({
      runId: retryRunId,
      vibeId: "vibe-2",
      workspaceId: "ws-1",
      repoUrl: "https://github.com/org/repo",
      commit: "def5678",
      stage: "developer.local" as SecurityStage,
      providerName: "semgrep",
      status: "completed",
      conclusion: "warn",
      summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      policyLevel: "warn",
      pushed: false,
    });
    manager.store.upsertFinding({
      ...finding,
      scanRunId: retryRunId,
      vibeId: "vibe-2",
      status: "open",
      firstSeenAt: Date.now(),
      lastSeenAt: Date.now(),
    });

    await internal.retryUnpushed();

    expect(pushedPayloads).toHaveLength(2);
    const retryInput = pushedPayloads[1]?.input as {
      findings: Array<Record<string, unknown>>;
    };
    expect(retryInput.findings).toHaveLength(1);
    expect(retryInput.findings[0]?.col).toBe(7);
    expect("column" in (retryInput.findings[0] ?? {})).toBe(false);
  });
});

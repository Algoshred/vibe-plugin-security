import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";

import type { StorageProvider } from "@vibecontrols/plugin-sdk/contract";

import { AgentSecurityStore } from "../src/agent-store.js";
import { SecurityManager } from "../src/manager.js";

function createMockEncryptedStorage(): {
  provider: StorageProvider;
  entries: Map<string, string>;
} {
  const entries = new Map<string, string>();
  const provider: StorageProvider = {
    async get<T = unknown>(namespace: string, key: string): Promise<T | null> {
      const raw = entries.get(`${namespace}:${key}`);
      return raw ? (JSON.parse(raw) as T) : null;
    },
    async set<T = unknown>(namespace: string, key: string, value: T): Promise<void> {
      entries.set(`${namespace}:${key}`, JSON.stringify(value));
    },
    async delete(namespace: string, key: string): Promise<boolean> {
      return entries.delete(`${namespace}:${key}`);
    },
    async list(namespace: string): Promise<string[]> {
      const prefix = `${namespace}:`;
      const keys: string[] = [];
      for (const k of entries.keys()) {
        if (k.startsWith(prefix)) keys.push(k.slice(prefix.length));
      }
      return keys;
    },
  };
  return { provider, entries };
}

describe("AgentSecurityStore", () => {
  let store: AgentSecurityStore;
  let storage: ReturnType<typeof createMockEncryptedStorage>;

  beforeEach(async () => {
    storage = createMockEncryptedStorage();
    store = new AgentSecurityStore();
    await store.init(storage.provider);
  });

  afterEach(() => {
    store.close();
  });

  test("insertRun + getRun round-trip and persists via encrypted host storage", async () => {
    store.insertRun({
      runId: "r1",
      vibeId: "v1",
      workspaceId: "w1",
      repoUrl: "https://token-user:synth-pass@github.com/foo/bar.git",
      commit: "abc123",
      stage: "pull_request.fast",
      providerName: "gitleaks",
      status: "queued",
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      policyLevel: "warn",
      pushed: false,
    });
    await store.flush();

    const r = store.getRun("r1");
    expect(r).toBeDefined();
    expect(r?.providerName).toBe("gitleaks");
    expect(r?.pushed).toBe(false);
    // Embedded URL credentials must be stripped before caching.
    expect(r?.repoUrl).toBe("https://github.com/foo/bar.git");
    expect(r?.repoUrl).not.toContain("synth-pass");

    // Reloading into a fresh store instance hydrates from host storage.
    const reloaded = new AgentSecurityStore();
    await reloaded.init(storage.provider);
    expect(reloaded.getRun("r1")?.providerName).toBe("gitleaks");
    reloaded.close();
  });

  test("updateRunStatus updates targeted fields", async () => {
    store.insertRun({
      runId: "r2",
      vibeId: "v1",
      workspaceId: "w1",
      repoUrl: "git@github.com:foo/bar.git",
      commit: "abc",
      stage: "build",
      providerName: "syft-grype",
      status: "queued",
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      policyLevel: "warn",
      pushed: false,
    });
    store.updateRunStatus("r2", "succeeded", {
      conclusion: "pass",
      finishedAt: 100,
      durationMs: 50,
      summary: { critical: 0, high: 0, medium: 2, low: 1, info: 0 },
    });
    await store.flush();
    const r = store.getRun("r2");
    expect(r?.status).toBe("succeeded");
    expect(r?.conclusion).toBe("pass");
    expect(r?.summary.medium).toBe(2);
  });

  test("listUnpushedRuns returns only pushed=false rows", () => {
    store.insertRun({
      runId: "r3",
      vibeId: "v1",
      workspaceId: "w1",
      repoUrl: "x",
      commit: "x",
      stage: "build",
      providerName: "p",
      status: "succeeded",
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      policyLevel: "warn",
      pushed: false,
    });
    store.insertRun({
      runId: "r4",
      vibeId: "v1",
      workspaceId: "w1",
      repoUrl: "x",
      commit: "x",
      stage: "build",
      providerName: "p",
      status: "succeeded",
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      policyLevel: "warn",
      pushed: true,
    });
    const unpushed = store.listUnpushedRuns();
    const ids = unpushed.map((r) => r.runId);
    expect(ids).toContain("r3");
    expect(ids).not.toContain("r4");
  });

  test("upsertFinding + listFindings filters and sanitizes secrets/PII before caching", async () => {
    const now = Date.now();
    const syntheticSecret = ["synth", "secret", "value", "9876543210"].join("-");
    store.upsertFinding({
      fingerprint: "fp1",
      vibeId: "v1",
      scanRunId: "r1",
      ruleId: "rule-1",
      title: "secret leaked",
      severity: "critical",
      category: "secret",
      status: "open",
      rawProviderRef: JSON.stringify({
        commit: "abc123",
        author: "Jane Doe",
        email: "jane.doe@example.com",
        secret: syntheticSecret,
      }),
      redactedSample: syntheticSecret,
      firstSeenAt: now,
      lastSeenAt: now,
    });
    store.upsertFinding({
      fingerprint: "fp2",
      vibeId: "v1",
      scanRunId: "r1",
      ruleId: "rule-2",
      title: "cve",
      severity: "low",
      category: "vuln",
      status: "open",
      firstSeenAt: now,
      lastSeenAt: now,
    });
    await store.flush();

    const crit = store.listFindings({ vibeId: "v1", severity: "critical" });
    expect(crit).toHaveLength(1);
    expect(crit[0].fingerprint).toBe("fp1");
    expect(crit[0].redactedSample).not.toContain(syntheticSecret);
    expect(crit[0].rawProviderRef).not.toContain("jane.doe@example.com");
    expect(crit[0].rawProviderRef).not.toContain("Jane Doe");
    expect(crit[0].rawProviderRef).not.toContain(syntheticSecret);
    expect(crit[0].rawProviderRef).toContain("abc123");
  });

  test("upsertEvidence persists through storage provider", async () => {
    store.upsertEvidence({
      evidenceId: "e1",
      scanRunId: "r1",
      type: "sarif",
      localPath: "/tmp/sarif.json",
      sha256: "abc",
      sizeBytes: 100,
      uploaded: false,
    });
    store.upsertEvidence({
      evidenceId: "e1",
      scanRunId: "r1",
      type: "sarif",
      localPath: "/tmp/sarif.json",
      sha256: "abc",
      sizeBytes: 100,
      uploaded: true,
      s3Bucket: "b",
      s3Key: "k",
    });
    await store.flush();
    expect(store.getEvidence("e1")?.uploaded).toBe(true);
  });

  test("SecurityManager.init never creates a plaintext security.sqlite file on disk", async () => {
    const dir = await fs.mkdtemp(path.join(tmpdir(), "vibe-security-no-sqlite-"));
    try {
      const manager = new SecurityManager();
      await manager.init({
        storage: storage.provider,
        getDataDir: () => dir,
      });
      manager.store.insertRun({
        runId: "r-confidential",
        vibeId: "v1",
        workspaceId: "w1",
        repoUrl: "https://github.com/org/private-repo.git",
        commit: "deadbeef",
        stage: "build",
        providerName: "syft-grype",
        status: "succeeded",
        summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        policyLevel: "block",
        pushed: false,
      });
      await manager.stop();

      const sqlitePath = path.join(dir, "security", "security.sqlite");
      await expect(fs.stat(sqlitePath)).rejects.toThrow();
      // Stored solely in host.storage
      expect(storage.entries.has("security:run:r-confidential")).toBe(true);
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });
});

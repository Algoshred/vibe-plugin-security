/**
 * Agent-side encrypted cache for scan runs, findings, and evidence.
 *
 * Findings live primarily in the backend (Prisma), but the agent keeps
 * a local cache so the UI is responsive without round-tripping every
 * query, and so failed pushes are retried on reconnect (rows with
 * `pushed=false`).
 *
 * Persistence routes exclusively through the host's encrypted
 * `StorageProvider` (backed by encrypted Skalex in the agent runtime).
 * Plaintext SQLite files are never written to disk; when no storage
 * provider is attached (e.g. unit tests), records remain memory-only.
 */
import type { StorageProvider } from "@vibecontrols/plugin-sdk/contract";

import { redactSecret } from "./fingerprint.js";
import type { EvidenceRecord, FindingRecord, ScanRunRecord, SecurityScanStatus } from "./types.js";

const STORAGE_NAMESPACE = "security";
const RUNS_INDEX_KEY = "runs:index";
const FINDINGS_INDEX_KEY = "findings:index";
const EVIDENCE_INDEX_KEY = "evidence:index";
const RUN_PREFIX = "run:";
const FINDING_PREFIX = "finding:";
const EVIDENCE_PREFIX = "evidence:";

const REDACTED_MARKER_RE = /^.{0,4}…[0-9a-f]{12}….{0,4}$/;
const SENSITIVE_REF_KEYS = new Set([
  "author",
  "authoremail",
  "committer",
  "committeremail",
  "email",
  "secret",
  "match",
  "token",
  "password",
]);
const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;

function sanitizeRepoUrl(repoUrl: string): string {
  try {
    const parsed = new URL(repoUrl);
    if (parsed.username || parsed.password) {
      parsed.username = "";
      parsed.password = "";
      return parsed.toString();
    }
  } catch {
    // Non-URL remote specs (e.g. git@github.com:org/repo.git) pass through unchanged.
  }
  return repoUrl;
}

function sanitizeJsonValue(value: unknown): unknown {
  if (typeof value === "string") {
    return value.replace(EMAIL_RE, "[REDACTED_EMAIL]");
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeJsonValue(item));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_REF_KEYS.has(k.toLowerCase())) continue;
      out[k] = sanitizeJsonValue(v);
    }
    return out;
  }
  return value;
}

function sanitizeRawProviderRef(rawRef?: string): string | undefined {
  if (!rawRef) return undefined;
  try {
    const parsed = JSON.parse(rawRef) as unknown;
    const cleaned = sanitizeJsonValue(parsed);
    return JSON.stringify(cleaned);
  } catch {
    return rawRef.replace(EMAIL_RE, "[REDACTED_EMAIL]");
  }
}

function sanitizeFindingForCache(f: FindingRecord): FindingRecord {
  let redactedSample = f.redactedSample;
  if (
    f.category === "secret" &&
    redactedSample &&
    redactedSample !== "REDACTED" &&
    redactedSample !== "[REDACTED]" &&
    !REDACTED_MARKER_RE.test(redactedSample)
  ) {
    redactedSample = redactSecret(redactedSample);
  }
  return {
    ...f,
    rawProviderRef: sanitizeRawProviderRef(f.rawProviderRef),
    redactedSample,
  };
}

function findingCompositeKey(vibeId: string, fingerprint: string): string {
  return `${vibeId}:${fingerprint}`;
}

export class AgentSecurityStore {
  private storage?: StorageProvider;
  private initialized = false;
  private runs = new Map<string, ScanRunRecord>();
  private findings = new Map<string, FindingRecord>();
  private evidence = new Map<string, EvidenceRecord>();
  private pendingWrite: Promise<void> = Promise.resolve();

  async init(storage?: StorageProvider): Promise<void> {
    this.storage = storage;
    this.runs.clear();
    this.findings.clear();
    this.evidence.clear();
    this.pendingWrite = Promise.resolve();
    this.initialized = true;

    if (!storage) return;

    await this.hydrateFromStorage(storage);
  }

  async flush(): Promise<void> {
    await this.pendingWrite;
  }

  close(): void {
    this.storage = undefined;
    this.runs.clear();
    this.findings.clear();
    this.evidence.clear();
    this.initialized = false;
  }

  // ── Scan runs ────────────────────────────────────────────────────────

  insertRun(run: ScanRunRecord): void {
    this.requireInitialized();
    const sanitized: ScanRunRecord = {
      ...run,
      repoUrl: sanitizeRepoUrl(run.repoUrl),
      summary: { ...run.summary },
    };
    this.runs.set(sanitized.runId, sanitized);
    this.enqueuePersist(async (storage) => {
      await storage.set(STORAGE_NAMESPACE, `${RUN_PREFIX}${sanitized.runId}`, sanitized);
      await storage.set(STORAGE_NAMESPACE, RUNS_INDEX_KEY, [...this.runs.keys()]);
    });
  }

  updateRunStatus(
    runId: string,
    status: SecurityScanStatus,
    extra: Partial<ScanRunRecord> = {},
  ): void {
    this.requireInitialized();
    const existing = this.runs.get(runId);
    if (!existing) return;

    const updated: ScanRunRecord = {
      ...existing,
      status,
      ...(extra.conclusion !== undefined ? { conclusion: extra.conclusion } : {}),
      ...(extra.startedAt !== undefined ? { startedAt: extra.startedAt } : {}),
      ...(extra.finishedAt !== undefined ? { finishedAt: extra.finishedAt } : {}),
      ...(extra.durationMs !== undefined ? { durationMs: extra.durationMs } : {}),
      ...(extra.summary !== undefined ? { summary: { ...extra.summary } } : {}),
      ...(extra.errorReason !== undefined ? { errorReason: extra.errorReason } : {}),
      ...(extra.pushed !== undefined ? { pushed: extra.pushed } : {}),
    };
    this.runs.set(runId, updated);
    this.enqueuePersist(async (storage) => {
      await storage.set(STORAGE_NAMESPACE, `${RUN_PREFIX}${runId}`, updated);
    });
  }

  getRun(runId: string): ScanRunRecord | undefined {
    this.requireInitialized();
    const run = this.runs.get(runId);
    return run ? { ...run, summary: { ...run.summary } } : undefined;
  }

  listUnpushedRuns(): ScanRunRecord[] {
    this.requireInitialized();
    const out: ScanRunRecord[] = [];
    for (const run of this.runs.values()) {
      if (!run.pushed) {
        out.push({ ...run, summary: { ...run.summary } });
      }
    }
    return out;
  }

  // ── Findings ─────────────────────────────────────────────────────────

  upsertFinding(f: FindingRecord): void {
    this.requireInitialized();
    const sanitized = sanitizeFindingForCache(f);
    const key = findingCompositeKey(sanitized.vibeId, sanitized.fingerprint);
    this.findings.set(key, sanitized);
    this.enqueuePersist(async (storage) => {
      await storage.set(STORAGE_NAMESPACE, `${FINDING_PREFIX}${key}`, sanitized);
      await storage.set(STORAGE_NAMESPACE, FINDINGS_INDEX_KEY, [...this.findings.keys()]);
    });
  }

  listFindings(filter: {
    vibeId?: string;
    severity?: string;
    status?: string;
    limit?: number;
  }): FindingRecord[] {
    this.requireInitialized();
    const limit = Math.min(filter.limit ?? 200, 1000);
    const matches: FindingRecord[] = [];
    for (const f of this.findings.values()) {
      if (filter.vibeId && f.vibeId !== filter.vibeId) continue;
      if (filter.severity && f.severity !== filter.severity) continue;
      if (filter.status && f.status !== filter.status) continue;
      matches.push({ ...f, cwe: f.cwe ? [...f.cwe] : undefined });
    }
    matches.sort((a, b) => b.lastSeenAt - a.lastSeenAt);
    return matches.slice(0, limit);
  }

  // ── Evidence ─────────────────────────────────────────────────────────

  upsertEvidence(e: EvidenceRecord): void {
    this.requireInitialized();
    const copy: EvidenceRecord = { ...e };
    this.evidence.set(copy.evidenceId, copy);
    this.enqueuePersist(async (storage) => {
      await storage.set(STORAGE_NAMESPACE, `${EVIDENCE_PREFIX}${copy.evidenceId}`, copy);
      await storage.set(STORAGE_NAMESPACE, EVIDENCE_INDEX_KEY, [...this.evidence.keys()]);
    });
  }

  getEvidence(evidenceId: string): EvidenceRecord | undefined {
    this.requireInitialized();
    const e = this.evidence.get(evidenceId);
    return e ? { ...e } : undefined;
  }

  // ── Helpers ──────────────────────────────────────────────────────────

  private requireInitialized(): void {
    if (!this.initialized) {
      throw new Error("Agent security store not initialized");
    }
  }

  private enqueuePersist(fn: (storage: StorageProvider) => Promise<void>): void {
    const storage = this.storage;
    if (!storage) return;
    this.pendingWrite = this.pendingWrite
      .then(() => fn(storage))
      .catch(() => {
        // Persistence errors do not crash in-memory cache updates.
      });
  }

  private async hydrateFromStorage(storage: StorageProvider): Promise<void> {
    const runKeys = new Set<string>();
    const findingKeys = new Set<string>();
    const evidenceKeys = new Set<string>();

    const indexedRuns = await storage.get<string[]>(STORAGE_NAMESPACE, RUNS_INDEX_KEY);
    for (const id of indexedRuns ?? []) runKeys.add(`${RUN_PREFIX}${id}`);

    const indexedFindings = await storage.get<string[]>(STORAGE_NAMESPACE, FINDINGS_INDEX_KEY);
    for (const key of indexedFindings ?? []) findingKeys.add(`${FINDING_PREFIX}${key}`);

    const indexedEvidence = await storage.get<string[]>(STORAGE_NAMESPACE, EVIDENCE_INDEX_KEY);
    for (const id of indexedEvidence ?? []) evidenceKeys.add(`${EVIDENCE_PREFIX}${id}`);

    if (storage.list) {
      const listed = await storage.list(STORAGE_NAMESPACE);
      for (const k of listed) {
        if (k.startsWith(RUN_PREFIX)) runKeys.add(k);
        else if (k.startsWith(FINDING_PREFIX)) findingKeys.add(k);
        else if (k.startsWith(EVIDENCE_PREFIX)) evidenceKeys.add(k);
      }
    }

    for (const key of runKeys) {
      const run = await storage.get<ScanRunRecord>(STORAGE_NAMESPACE, key);
      if (run) this.runs.set(run.runId, run);
    }
    for (const key of findingKeys) {
      const finding = await storage.get<FindingRecord>(STORAGE_NAMESPACE, key);
      if (finding) {
        this.findings.set(findingCompositeKey(finding.vibeId, finding.fingerprint), finding);
      }
    }
    for (const key of evidenceKeys) {
      const ev = await storage.get<EvidenceRecord>(STORAGE_NAMESPACE, key);
      if (ev) this.evidence.set(ev.evidenceId, ev);
    }
  }
}

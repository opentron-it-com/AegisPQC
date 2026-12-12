/**
 * Shared TypeScript contract for the desktop UI and Rust-core IPC boundary.
 * Keep the matching Rust command names, event payloads, and serialized fields in sync.
 */
export const IPC_DISPATCH_COMMAND = "ipc_dispatch";
export const IPC_EVENT_CHANNEL = "pqc:event";

export type RunId = string;
export type PatchId = string;
export type Iso8601 = string;
export type PatchTarget = string;
export type ExecutionMode = "air-gapped" | "local" | "cloud";
export type Boundary = "application" | "identity" | "keyManagement" | "transport";

export interface EgressPayload {
  readonly payloadId?: string;
  readonly provider?: string;
  readonly content?: unknown;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export type EgressDecision =
  | { readonly allowed: true }
  | { readonly allowed: false; readonly reason: string };

export interface EgressAuditEntry {
  readonly seq: number;
  readonly at: Iso8601;
  readonly payloadId: string;
  readonly provider: string;
  readonly decision: EgressDecision;
  readonly bytes: number;
  readonly payloadSha256: string;
  readonly prevEntrySha256: string;
  readonly entrySha256: string;
}

export interface CryptoSlice {
  readonly text: string;
  readonly findings?: readonly unknown[];
  readonly [key: string]: unknown;
}

export interface VerificationStage {
  readonly stage: string;
  readonly passed: boolean;
  readonly detail?: string;
}

export interface HandshakeProbe {
  readonly downgradeAttempted: boolean;
  readonly failedClosed: boolean;
  readonly [key: string]: unknown;
}

export interface VerificationResult {
  readonly patchId: PatchId;
  readonly status: "verified" | "failed" | "skipped";
  readonly stages: readonly VerificationStage[];
  readonly probes: readonly HandshakeProbe[];
}

export interface PatchProposal {
  readonly id: PatchId;
  readonly findingId: string;
  readonly target: PatchTarget;
  readonly unifiedDiffRestored?: string | null;
  readonly [key: string]: unknown;
}

export interface PolicyRequirement {
  readonly tlsMinVersion?: string;
  readonly requiredGroups?: readonly string[];
  readonly [key: string]: unknown;
}

export interface PolicyRule {
  readonly id: string;
  readonly source: string;
  readonly appliesTo: readonly string[];
  readonly usage: string;
  readonly boundary: string;
  readonly minKeySizeBits?: number;
  readonly maxKeySizeBits?: number;
  readonly deprecatedAfter?: Iso8601;
  readonly disallowedAfter?: Iso8601;
  readonly migrationDeadline?: Iso8601;
  readonly requires?: PolicyRequirement;
  readonly sourceRef: string;
  readonly verifiedOn?: Iso8601;
  readonly [key: string]: unknown;
}

export interface PolicyPack {
  readonly version: string;
  readonly rules: readonly PolicyRule[];
}

export interface CryptoFinding {
  readonly id: string;
  readonly path: string;
  readonly line: number;
  readonly algorithm: string;
  readonly kind: string;
  readonly boundary: Boundary;
  readonly evidence: string;
  readonly confidence: "heuristic";
  readonly verified: false;
  readonly recommendation: string;
}

export interface MigrationPlan {
  readonly runId: RunId;
  readonly generatedAt: Iso8601;
  readonly automaticallyApplied: false;
  readonly items: readonly { readonly findingId: string; readonly sourceAlgorithm: string; readonly recommendation: string; readonly phases: readonly string[] }[];
}

export interface ReadinessScore {
  readonly runId: RunId;
  readonly overall: number;
  readonly computedAt: Iso8601;
  readonly canaryLeaks: number;
  readonly byBoundary: Readonly<Record<Boundary, number>>;
  readonly findingsByBoundary: Readonly<Record<Boundary, number>>;
  readonly coveragePct: number;
  readonly migrationCompletenessPct: number;
  readonly downgradeResistancePct: number;
  readonly regressions: readonly string[];
  readonly configured: boolean;
  readonly scoreStatus: "insufficient-evidence" | "measured";
  readonly inventoryPresent: boolean;
  readonly inventoryCount: number;
  readonly classicalFindings: number;
  readonly postQuantumFindings: number;
  readonly limitations: string;
  readonly [key: string]: unknown;
}

export interface CbomDocument {
  readonly [key: string]: unknown;
}

export interface HandshakeProbeResult {
  readonly [key: string]: unknown;
}

export interface AuditVerification {
  readonly chain: { readonly ok: true } | { readonly ok: false; readonly brokenAtSeq: number };
  readonly degraded: boolean;
  readonly unpersistedCount: number;
  /** Highest sequence assigned by the core for this run; detects a truncated UI snapshot. */
  readonly lastSeq: number;
}

export interface IpcCommands {
  "egress.record": (args: { readonly runId: RunId; readonly payload: EgressPayload; readonly allowed: boolean; readonly reason?: string }) => EgressAuditEntry;
  "egress.audit": (args: { readonly runId: RunId; readonly fromSeq?: number }) => readonly EgressAuditEntry[];
  "egress.verify": (args: { readonly runId: RunId }) => AuditVerification;
  "crypto.scan": (args: { readonly runId: RunId; readonly path: string }) => { readonly findings: readonly CryptoFinding[]; readonly count: number; readonly confidence: "heuristic"; readonly sourceContentLeavesDevice: true };
  "crypto.inventory": (args: { readonly runId: RunId }) => { readonly runId: RunId; readonly findings: readonly CryptoFinding[] };
  "crypto.migrationPlan": (args: { readonly runId: RunId }) => MigrationPlan;
  "patch.list": (args: { readonly runId: RunId }) => readonly PatchProposal[];
  "patch.upsert": (args: { readonly runId: RunId; readonly patch: PatchProposal }) => PatchProposal;
  "policy.get": () => PolicyPack;
  "policy.set": (args: { readonly policy: PolicyPack }) => PolicyPack;
  "readiness.get": (args: { readonly runId: RunId }) => ReadinessScore;
}

export type IpcEvent =
  | { readonly name: "egress.entry"; readonly runId: RunId; readonly seq: number; readonly entry: EgressAuditEntry }
  | { readonly name: "patch.verified"; readonly runId: RunId; readonly seq: number; readonly result: VerificationResult };

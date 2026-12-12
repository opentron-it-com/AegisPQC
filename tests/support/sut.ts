import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type {
  CryptoSlice, EgressAuditEntry, EgressDecision, EgressPayload, ExecutionMode,
  HandshakeProbeResult, PolicyPack, ReadinessScore, CbomDocument, VerificationResult, Iso8601, RunId,
} from "../../src/contract";
import { RustHarness } from "./rustHarness";

// BoundONLY to the shipped Rust core. No runtime imports from src/ are allowed (see tests/unit/noTsSut.test.ts).
export const harness = RustHarness.start();

interface Identity { implementation: string; crateVersion: string; gitSha: string; binarySha256: string }

/** Await in a global setup: proves the tests talk to the real Rust binary. */
export async function assertRustCore(): Promise<Identity> {
  const id = await harness.call<Identity>("harness.identity");
  const actual = createHash("sha256").update(readFileSync(process.env.PQC_HARNESS_BIN!)).digest("hex");
  if (id.implementation !== "rust") throw new Error(`SUT is not the Rust core: ${id.implementation}`);
  if (id.binarySha256 !== actual) throw new Error("harness binary hash mismatch");
  return id;
}

export const CANARY = process.env.PQC_TEST_CANARY ?? "CANARY-7f3a91c2e5b84d06";

export const egressGate = {
  inspect: (payload: EgressPayload | unknown, mode: ExecutionMode) =>
    harness.call<EgressDecision>("gate.inspect", { payload, mode }),
  templates: () => harness.call<readonly string[]>("gate.templates"),
  sentBytes: (runId: RunId, payloadId: string) => harness.call<string>("gate.sentBytes", { runId, payloadId }),
  async *auditLog(runId: RunId, fromSeq?: number): AsyncGenerator<EgressAuditEntry> {
    for (const e of await harness.call<EgressAuditEntry[]>("gate.auditLog", { runId, fromSeq })) yield e;
  },
};

export const canaryRegistry = {
  register: (runId: RunId, canary: string) => harness.call<void>("canary.register", { runId, canary }),
  list: (runId: RunId) => harness.call<readonly string[]>("canary.list", { runId }),
};

export const pseudonymizer = {
  slice: (finding: unknown, runId: RunId) =>
    harness.call<{ slice: CryptoSlice; vault: { runId: RunId; vaultId: string } }>("pseudonymizer.slice", { finding, runId }),
  restore: (text: string, vault: unknown) => harness.call<string>("pseudonymizer.restore", { text, vault }),
};

export const readinessScorer = {
  score: (cbom: CbomDocument, results: readonly VerificationResult[], policy: PolicyPack, now: Iso8601, prev?: ReadinessScore) =>
    harness.call<ReadinessScore>("scorer.score", { cbom, results, policy, now, prev }),
};

export const handshakeProber = {
  probe: (host: string, port: number, policy: PolicyPack, signal?: AbortSignal) =>
    harness.call<HandshakeProbeResult>("prober.probe", { host, port, policy }, signal),
};

export const contract = {
  normalizePath: (p: string) => harness.call<string>("contract.normalizePath", { p }),
  verifyAuditChain: (entries: readonly EgressAuditEntry[]) =>
    harness.call<{ ok: true } | { ok: false; brokenAtSeq: number }>("contract.verifyAuditChain", { entries }),
};
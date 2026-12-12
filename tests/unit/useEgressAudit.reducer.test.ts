import { describe, it, expect } from "vitest";
import type { EgressAuditEntry } from "../../src/contract";
import { auditReducer, auditStatus, initialAuditState, type AuditState } from "../../src/hooks/useEgressAudit";
import { parseAuditVerification, type AuditVerification } from "../../src/ipc/auditVerification";

const RUN = "R-audit";
const e = (seq: number, allowed = true): EgressAuditEntry => ({
  seq, at: "2026-12-12T00:00:00Z", payloadId: `P-${seq}`, provider: "cloud-a",
  decision: allowed ? { allowed: true } : { allowed: false, reason: "CANARY_DETECTED" },
  bytes: 10, payloadSha256: "0".repeat(64), prevEntrySha256: "0".repeat(64), entrySha256: "0".repeat(64),
});
const snapshot = (entries: EgressAuditEntry[], s: AuditState = initialAuditState(RUN)): AuditState =>
  auditReducer(s, { type: "snapshot", runId: RUN, entries });
const good = (lastSeq: number): AuditVerification => ({ chain: { ok: true }, degraded: false, unpersistedCount: 0, lastSeq });
const verified = (s: AuditState, v: AuditVerification, forSeq = s.lastSeq): AuditState =>
  auditReducer(s, { type: "verification", runId: RUN, result: v, forSeq });

describe("baseline and gaps (seq starts at 1)", () => {
  it("gap at 0 when the snapshot starts at seq 3", () => {
    const s = snapshot([e(3), e(4)]);
    expect(s.gapAfterSeq).toBe(0);
    expect(s.entries).toHaveLength(0);
  });
  it("accepts a contiguous log from 1", () => {
    const s = snapshot([e(1), e(2), e(3)]);
    expect(s.gapAfterSeq).toBeNull();
    expect(s.lastSeq).toBe(3);
  });
  it("stops at an interior hole and heals on backfill", () => {
    const g = snapshot([e(1), e(2), e(4)]);
    expect(g.gapAfterSeq).toBe(2);
    const f = auditReducer(g, { type: "backfill", runId: RUN, entries: [e(2), e(3), e(4)] });
    expect(f.gapAfterSeq).toBeNull();
    expect(f.entries.map((x) => x.seq)).toEqual([1, 2, 3, 4]);
  });
  it("drops duplicates, rejects seq 0, counts blocked, ignores other runs", () => {
    expect(snapshot([e(1), e(1), e(2)]).entries).toHaveLength(2);
    expect(snapshot([e(0), e(1)]).error).toMatch(/invalid seq 0/);
    expect(snapshot([e(1), e(2, false)]).blockedCount).toBe(1);
    const s = snapshot([e(1)]);
    expect(auditReducer(s, { type: "live", runId: "other", entries: [e(2)] })).toBe(s);
  });
});

describe("auditStatus: complete requires verification", () => {
  const log = () => snapshot([e(1), e(2), e(3)]);

  it("gapless but unverified is 'verifying'", () => expect(auditStatus(log())).toBe("verifying"));
  it("complete only when chain ok, not degraded, nothing unpersisted, lastSeq matches", () =>
    expect(auditStatus(verified(log(), good(3)))).toBe("complete"));
  it("tampered despite gapless seqs", () => {
    const s = verified(log(), { ...good(3), chain: { ok: false, brokenAtSeq: 2 } });
    expect(auditStatus(s)).toBe("tampered");
  });
  it("degraded / unpersisted", () => {
    expect(auditStatus(verified(log(), { ...good(3), degraded: true }))).toBe("degraded");
    expect(auditStatus(verified(log(), { ...good(3), unpersistedCount: 2 }))).toBe("unpersisted");
  });
  it("tail truncation: core lastSeq ahead of what the UI holds is not complete", () =>
    expect(auditStatus(verified(log(), good(5)))).toBe("verifying"));
  it("verification is stale once newer entries arrive", () => {
    const s = auditReducer(verified(log(), good(3)), { type: "live", runId: RUN, entries: [e(4)] });
    expect(auditStatus(s)).toBe("verifying");
  });
  it("verify failure clears earlier success", () => {
    const s = auditReducer(verified(log(), good(3)), { type: "verifyError", runId: RUN, message: "boom" });
    expect(auditStatus(s)).toBe("unverified");
  });
  it("gap outranks verification; loading and error states", () => {
    expect(auditStatus(verified(snapshot([e(1), e(3)]), good(1)))).toBe("gap");
    expect(auditStatus(initialAuditState(RUN))).toBe("loading");
    expect(auditStatus(auditReducer(initialAuditState(RUN), { type: "error", runId: RUN, message: "x" }))).toBe("error");
  });
});

describe("parseAuditVerification", () => {
  it("accepts well-formed answers", () => {
    expect(parseAuditVerification(good(3))).toEqual(good(3));
  });
  it.each([
    ["null", null],
    ["missing lastSeq", { chain: { ok: true }, degraded: false, unpersistedCount: 0 }],
    ["missing chain", { degraded: false, unpersistedCount: 0, lastSeq: 1 }],
    ["chain.ok false without brokenAtSeq", { chain: { ok: false }, degraded: false, unpersistedCount: 0, lastSeq: 1 }],
    ["non-boolean degraded", { chain: { ok: true }, degraded: "no", unpersistedCount: 0, lastSeq: 1 }],
    ["negative unpersistedCount", { chain: { ok: true }, degraded: false, unpersistedCount: -1, lastSeq: 1 }],])("rejects %s", (_n, raw) => expect(() => parseAuditVerification(raw)).toThrow());
});
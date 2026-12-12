import { useCallback, useEffect, useReducer, useState } from "react";
import type { EgressAuditEntry, RunId } from "../contract";
import { call, subscribe } from "../ipc/client";
import { parseAuditVerification, type AuditVerification } from "../ipc/auditVerification";

export const FIRST_SEQ = 1; // contract v2: per-run, monotonic, gapless
const FLUSH_MS = 100;
const VERIFY_DEBOUNCE_MS = 250;

export interface AuditState {
  readonly runId: RunId;
  readonly entries: readonly EgressAuditEntry[];
  readonly pending: readonly EgressAuditEntry[];
  readonly lastSeq: number;               // highest seq in the contiguous prefix; 0 = none
  readonly blockedCount: number;
  readonly ready: boolean;
  readonly gapAfterSeq: number | null;    // 0 = log does not start at seq 1
  readonly error: string | null;
  readonly verification: AuditVerification | null;
  readonly verifiedAtSeq: number | null;  // lastSeq when verification was requested
  readonly verifyError: string | null;
}

export type AuditAction =
  | { type: "reset"; runId: RunId }
  | { type: "snapshot" | "live" | "backfill"; runId: RunId; entries: readonly EgressAuditEntry[] }
  | { type: "verification"; runId: RunId; result: AuditVerification; forSeq: number }
  | { type: "verifyError"; runId: RunId; message: string }
  | { type: "error"; runId: RunId; message: string };

export const initialAuditState = (runId: RunId): AuditState => ({
  runId, entries: [], pending: [], lastSeq: FIRST_SEQ - 1, blockedCount: 0, ready: false,
  gapAfterSeq: null, error: null, verification: null, verifiedAtSeq: null, verifyError: null,
});

export function mergeAuditEntries(state: AuditState, incoming: readonly EgressAuditEntry[]): AuditState {
  const malformed = incoming.find((e) => !Number.isInteger(e.seq) || e.seq < FIRST_SEQ);
  if (malformed) {
    return { ...state, error: `Audit log has invalid seq ${malformed.seq}; sequences start at ${FIRST_SEQ}.` };
  }
  const sorted = [...incoming].sort((a, b) => a.seq - b.seq);
  const accepted: EgressAuditEntry[] = [];
  let { lastSeq, blockedCount } = state;
  let gap: number | null = null;

  for (const e of sorted) {
    if (e.seq <= lastSeq) continue;
    if (e.seq !== lastSeq + 1) { gap = lastSeq; break; }
    accepted.push(e);
    lastSeq = e.seq;
    if (!e.decision.allowed) blockedCount += 1;
  }

  const gapAfterSeq = gap ?? (accepted.length === 0 ? state.gapAfterSeq : null);
  if (accepted.length === 0 && gapAfterSeq === state.gapAfterSeq) return state;
  return {
    ...state, lastSeq, blockedCount, gapAfterSeq,
    entries: accepted.length > 0 ? [...state.entries, ...accepted] : state.entries,
  };
}

export function auditReducer(state: AuditState, action: AuditAction): AuditState {
  if (action.type === "reset") return initialAuditState(action.runId);
  if (action.runId !== state.runId) return state; // late response from a previous run
  switch (action.type) {
    case "snapshot":
      return mergeAuditEntries({ ...state, ready: true, pending: [], error: null }, [...action.entries, ...state.pending]);
    case "live":
      return state.ready
        ? mergeAuditEntries(state, action.entries)
        : { ...state, pending: [...state.pending, ...action.entries] };
    case "backfill":
      return mergeAuditEntries({ ...state, error: null }, action.entries);
    case "verification":
      return { ...state, verification: action.result, verifiedAtSeq: action.forSeq, verifyError: null };
    case "verifyError":
      return { ...state, verification: null, verifiedAtSeq: null, verifyError: action.message };
    case "error":
      return { ...state, error: action.message };
  }
}

export type AuditStatus =
  | "loading" | "error" | "gap" | "unverified" | "verifying"
  | "tampered" | "degraded" | "unpersisted" | "complete";

/** The ONLY place "complete" is decided. Missing or stale evidence is never complete. */
export function auditStatus(s: AuditState): AuditStatus {
  if (s.error !== null) return "error";
  if (!s.ready) return "loading";
  if (s.gapAfterSeq !== null) return "gap";
  if (s.verifyError !== null) return "unverified";
  const v = s.verification;
  if (v === null || s.verifiedAtSeq !== s.lastSeq) return "verifying";
  if (!v.chain.ok) return "tampered";
  if (v.lastSeq !== s.lastSeq) return "verifying"; // core has more (or different) entries than we hold
  if (v.degraded) return "degraded";
  if (v.unpersistedCount > 0) return "unpersisted";
  return "complete";
}

export interface EgressAuditView {
  readonly entries: readonly EgressAuditEntry[];
  readonly blockedCount: number;
  readonly ready: boolean;
  readonly gapAfterSeq: number | null;
  readonly status: AuditStatus;
  readonly complete: boolean; // === (status === "complete")
  readonly verification: AuditVerification | null;
  readonly error: string | null;
  readonly reload: () => void;
}

export function useEgressAudit(runId: RunId): EgressAuditView {
  const [state, dispatch] = useReducer(auditReducer, runId, initialAuditState);
  const [attempt, setAttempt] = useState(0);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const buffer: EgressAuditEntry[] = [];

    dispatch({ type: "reset", runId });

    const flush = () => {
      timer = undefined;
      if (!disposed && buffer.length > 0) dispatch({ type: "live", runId, entries: buffer.splice(0) });
    };

    void (async () => {
      try {
        // Subscribe BEFORE the snapshot so no event is lost; live events queue until it lands.
        const off = await subscribe((ev) => {
          if (ev.name !== "egress.entry" || ev.runId !== runId) return;
          buffer.push(ev.entry);
          timer ??= setTimeout(flush, FLUSH_MS);
        });
        if (disposed) { off(); return; } // unmounted while listen() was pending
        unlisten = off;
        const entries = await call("egress.audit", { runId });
        if (!disposed) dispatch({ type: "snapshot", runId, entries });
      } catch (e) {
        if (!disposed) dispatch({ type: "error", runId, message: String(e) });
      }
    })();

    return () => {
      disposed = true;
      unlisten?.();
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [runId, attempt]);

  const current = state.runId === runId ? state : initialAuditState(runId);
  const { gapAfterSeq, ready, lastSeq } = current;

  // Gap backfill (fromSeq inclusive; gap 0 requests from seq 1).
  useEffect(() => {
    if (gapAfterSeq === null) return;
    let cancelled = false;
    call("egress.audit", { runId, fromSeq: Math.max(FIRST_SEQ, gapAfterSeq) }).then(
      (entries) => { if (!cancelled) dispatch({ type: "backfill", runId, entries }); },
      (e) => { if (!cancelled) dispatch({ type: "error", runId, message: String(e) }); },
    );
    return () => { cancelled = true; };
  }, [runId, gapAfterSeq]);

  // Core-side verification, re-run (debounced) whenever the held prefix grows.
  useEffect(() => {
    if (!ready || gapAfterSeq !== null) return;
    let cancelled = false;
    const t = setTimeout(() => {
      call("egress.verify", { runId }).then(
        (raw) => {
          if (cancelled) return;
          try {
            dispatch({ type: "verification", runId, result: parseAuditVerification(raw), forSeq: lastSeq });
          } catch (e) {
            dispatch({ type: "verifyError", runId, message: String(e) });
          }
        },
        (e) => { if (!cancelled) dispatch({ type: "verifyError", runId, message: String(e) }); },
      );
    }, VERIFY_DEBOUNCE_MS);
    return () => { cancelled = true; clearTimeout(t); };
  }, [runId, ready, gapAfterSeq, lastSeq, attempt]);

  const status = auditStatus(current);
  return {
    entries: current.entries, blockedCount: current.blockedCount, ready, gapAfterSeq,
    status, complete: status === "complete", verification: current.verification,
    error: current.error, reload,
  };
}
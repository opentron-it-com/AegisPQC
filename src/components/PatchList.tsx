import { useCallback, useEffect, useMemo, useRef, useState, type ReactElement } from "react";
import type { PatchId, PatchProposal, PatchTarget, RunId, VerificationResult } from "../contract";
import { call } from "../ipc/client";
import { useRunEvents } from "../hooks/useRunEvents";

interface Item { readonly patch: PatchProposal; readonly result?: VerificationResult }

function statusText(r?: VerificationResult): string {
  if (!r) return "… Pending verification";
  // A forced downgrade that was accepted is a failure, never neutral.
  if (r.probes.some((p) => p.downgradeAttempted && !p.failedClosed)) {
    return "✕ Downgrade accepted: server did not fail closed";
  }
  switch (r.status) {
    case "verified": return "✓ Verified";
    case "failed": {
      const stage = r.stages.find((s) => !s.passed);
      return `✕ Failed${stage ? ` at ${stage.stage}` : ""}`;
    }
    case "skipped": return "– Skipped";
  }
}

export function PatchList({ runId }: { runId: RunId }): ReactElement {
  const [items, setItems] = useState<readonly Item[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((n) => n + 1), []);

  const knownIds = useRef<ReadonlySet<PatchId>>(new Set());
  useEffect(() => {
    knownIds.current = new Set(items.map((it) => it.patch.id));
  }, [items]);

  useRunEvents(
    runId,
    (ev) => {
      if (ev.name !== "patch.verified") return;
      const { result } = ev;
      if (!knownIds.current.has(result.patchId)) { reload(); return; }
      setItems((prev) => prev.map((it) => (it.patch.id === result.patchId ? { ...it, result } : it)));
    },
    reload,
  );

  useEffect(() => {
    let cancelled = false;
    call("patch.list", { runId }).then(
      (list) => { if (!cancelled) { setItems(list.map((patch) => ({ patch }))); setError(null); } },
      (e) => { if (!cancelled) setError(String(e)); },
    );
    return () => { cancelled = true; };
  }, [runId, tick]);

  const groups = useMemo(() => {
    const m = new Map<PatchTarget, Item[]>();
    for (const it of items) m.set(it.patch.target, [...(m.get(it.patch.target) ?? []), it]);
    return [...m.entries()];
  }, [items]);

  if (error) return <p role="alert">Patches unavailable: {error} <button type="button" onClick={reload}>Retry</button></p>;

  return (
    <section aria-labelledby="patches-h">
      <h2 id="patches-h">Proposed patches</h2>
      {groups.length === 0 && <p role="status">No patches yet.</p>}
      {groups.map(([target, list]) => (
        <section key={target} aria-label={target}>
          <h3>{target}</h3>
          <ul>
            {list.map(({ patch, result }) => (
              <li key={patch.id}>
                <p>Finding <code>{patch.findingId}</code>: {statusText(result)}</p>
                <details>
                  <summary>Diff</summary>
                  {/* Restored diff comes from the core only; the UI never holds the vault. */}
                  <pre tabIndex={0}>{patch.unifiedDiffRestored ?? "Restored diff not available (local restore pending)."}</pre>
                </details>
              </li>
            ))}
          </ul>
        </section>
      ))}
    </section>
  );
}
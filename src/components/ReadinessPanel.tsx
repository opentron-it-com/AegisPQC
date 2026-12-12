import { useCallback, useEffect, useState, type ReactElement } from "react";
import type { Boundary, ReadinessScore, RunId } from "../contract";
import { call } from "../ipc/client";
import { useRunEvents } from "../hooks/useRunEvents";

const BOUNDARIES: readonly { key: Boundary; label: string }[] = [
  { key: "application", label: "Application" },
  { key: "identity", label: "Identity" },
  { key: "keyManagement", label: "Key management" },
  { key: "transport", label: "Transport" },
];

function Meter({ label, value }: { label: string; value: number }): ReactElement {
  const id = `m-${label.replace(/\W+/g, "-").toLowerCase()}`;
  return (
    <div>
      <label htmlFor={id}>{label}: {Math.round(value)}%</label>
      <meter id={id} min={0} max={100} value={value}>{Math.round(value)}%</meter>
    </div>
  );
}

export function ReadinessPanel({ runId }: { runId: RunId }): ReactElement {
  const [score, setScore] = useState<ReadinessScore | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const refresh = useCallback(() => setTick((n) => n + 1), []);

  useRunEvents(runId, (ev) => { if (ev.name === "patch.verified") refresh(); }, refresh);

  useEffect(() => {
    let cancelled = false;
    call("readiness.get", { runId }).then(
      (s) => { if (!cancelled) { setScore(s); setError(null); } },
      (e) => { if (!cancelled) setError(String(e)); },
    );
    return () => { cancelled = true; };
  }, [runId, tick]);

  const current = score && score.runId === runId ? score : null;
  if (error) return <p role="alert">Readiness unavailable: {error}</p>;
  if (!current) return <p role="status">Computing readiness…</p>;

  return (
    <section aria-labelledby="readiness-h">
      <h2 id="readiness-h">Post-quantum readiness</h2>
      <p>
        Overall <strong>{Math.round(current.overall)}/100</strong>, computed{" "}
        <time dateTime={current.computedAt}>{new Date(current.computedAt).toLocaleString()}</time>
      </p>
      {current.scoreStatus === "insufficient-evidence" && <p role="alert">Readiness is unscored: required coverage and interoperability evidence is missing.</p>}
      <p role="note">{current.limitations}</p>
      <p>Inventory evidence: {current.inventoryCount} marker(s), including {current.classicalFindings} classical and {current.postQuantumFindings} post-quantum matches. This is not a coverage proof.</p>
      {current.canaryLeaks > 0 && (
        <p role="alert">✕ {current.canaryLeaks} canary leak(s) detected. Egress is compromised.</p>
      )}
      {BOUNDARIES.map((b) => <div key={b.key}><Meter label={`${b.label} readiness`} value={current.byBoundary[b.key]} /><p>{current.findingsByBoundary[b.key]} crypto marker(s) inventoried</p></div>)}
      <Meter label="Coverage" value={current.coveragePct} />
      <Meter label="Migration completeness" value={current.migrationCompletenessPct} />
      <Meter label="Downgrade resistance" value={current.downgradeResistancePct} />
      <h3>Regressions ({current.regressions.length})</h3>
      {current.regressions.length === 0
        ? <p>No new classical findings since the previous run.</p>
        : <ul>{current.regressions.map((id) => <li key={id}><code>{id}</code></li>)}</ul>}
    </section>
  );
}
import { useState, type FormEvent, type ReactElement } from "react";
import type { CryptoFinding, MigrationPlan, RunId } from "../contract";
import { call } from "../ipc/client";

export function CryptoInventoryPanel({ runId }: { runId: RunId }): ReactElement {
  const [path, setPath] = useState("");
  const [findings, setFindings] = useState<readonly CryptoFinding[]>([]);
  const [plan, setPlan] = useState<MigrationPlan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function scan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await call("crypto.scan", { runId, path });
      setFindings(result.findings);
      setPlan(await call("crypto.migrationPlan", { runId }));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="crypto-inventory-heading">
      <h2 id="crypto-inventory-heading">Local cryptographic inventory</h2>
      <p>Heuristic source scan only. Source content is processed locally; findings require human confirmation.</p>
      <form onSubmit={scan}>
        <label htmlFor="crypto-scan-path">Project directory</label>
        <input id="crypto-scan-path" value={path} onChange={(e) => setPath(e.target.value)} required />
        <button type="submit" disabled={busy}>{busy ? "Scanning…" : "Scan locally"}</button>
      </form>
      {error && <p role="alert">Inventory unavailable: {error}</p>}
      {findings.length > 0 && <>
        <h3>Findings ({findings.length})</h3>
        <ul>{findings.map((finding) => (
          <li key={finding.id}>
            <strong>{finding.algorithm}</strong> · {finding.boundary} · {finding.path}:{finding.line}
            <p>{finding.recommendation}</p>
            <code>{finding.evidence}</code>
          </li>
        ))}</ul>
      </>}
      {plan && <>
        <h3>Migration plan (recommendations only)</h3>
        {plan.items.length === 0 ? <p>No classical cryptographic matches found in this scan.</p> :
          <ol>{plan.items.map((item) => <li key={item.findingId}>
            {item.sourceAlgorithm}: {item.recommendation}
            <ol>{item.phases.map((phase) => <li key={phase}>{phase}</li>)}</ol>
          </li>)}</ol>}
      </>}
    </section>
  );
}

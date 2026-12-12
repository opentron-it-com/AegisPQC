import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { CryptoInventoryPanel } from "./components/CryptoInventoryPanel";
import { EgressAuditLog } from "./components/EgressAuditLog";
import { PatchList } from "./components/PatchList";
import { PolicyDeadlines } from "./components/PolicyDeadlines";
import { ReadinessPanel } from "./components/ReadinessPanel";

const runId = new URLSearchParams(window.location.search).get("run") ?? "local";

function App() {
  return (
    <main>
      <h1>JVMAI Security &amp; PQC Readiness</h1>
      <PolicyDeadlines />
      <CryptoInventoryPanel runId={runId} />
      <ReadinessPanel runId={runId} />
      <PatchList runId={runId} />
      <EgressAuditLog runId={runId} />
    </main>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode><App /></StrictMode>,
);

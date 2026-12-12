import { memo, useId, useRef, type ReactElement } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { EgressAuditEntry, RunId } from "../contract";
import { useEgressAudit, type AuditStatus } from "../hooks/useEgressAudit";
import type { AuditVerification } from "../ipc/auditVerification";
import "./EgressAuditLog.css";

const ROW_HEIGHT = 36;
const timeFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "medium" });

function integrityMessage(
  status: AuditStatus, gapAfterSeq: number | null, error: string | null, v: AuditVerification | null,
): { text: string; severe: boolean } {
  switch (status) {
    case "complete": return { text: "✓ Log verified: hash chain intact, fully persisted", severe: false };
    case "loading": return { text: "Loading audit log…", severe: false };
    case "verifying": return { text: "… Verifying log integrity. Not yet confirmed complete.", severe: false };
    case "gap": return { text: `✕ Sequence gap after entry ${gapAfterSeq}. Log is NOT complete; later entries are withheld.`, severe: true };
    case "error": return { text: `✕ Audit log unavailable: ${error}`, severe: true };
    case "unverified": return { text: "✕ Integrity could not be verified. Treat this log as untrusted.", severe: true };
    case "tampered": {
      const at = v && !v.chain.ok ? ` at entry ${v.chain.brokenAtSeq}` : "";
      return { text: `✕ Hash chain broken${at}. The log may have been tampered with.`, severe: true };
    }
    case "degraded": return { text: "✕ Audit logging is degraded. This log may be incomplete.", severe: true };
    case "unpersisted":
      return { text: `✕ ${v?.unpersistedCount ?? "Some"} entries are not yet persisted. They could be lost on a crash.`, severe: true };
  }
}

const Row = memo(function Row(props: { entry: EgressAuditEntry; rowIndex: number; start: number }): ReactElement {
  const { entry, rowIndex, start } = props;
  const blocked = !entry.decision.allowed;
  return (
    <div
      role="row"
      aria-rowindex={rowIndex}
      className={blocked ? "audit-row audit-row--blocked" : "audit-row"}
      style={{ height: ROW_HEIGHT, transform: `translateY(${start}px)` }}
    >
      <span role="cell">{entry.seq}</span>
      <span role="cell"><time dateTime={entry.at}>{timeFmt.format(new Date(entry.at))}</time></span>
      <span role="cell">{entry.provider}</span>
      <span role="cell">{entry.decision.allowed ? "✓ Allowed" : `✕ Blocked: ${entry.decision.reason}`}</span>
      <span role="cell" className="audit-col--wide">{entry.bytes.toLocaleString()}</span>
      <span role="cell" className="audit-col--wide">
        <code title={entry.payloadSha256}>{entry.payloadSha256.slice(0, 12)}</code>
      </span>
    </div>
  );
});

export function EgressAuditLog({ runId }: { runId: RunId }): ReactElement {
  const { entries, blockedCount, ready, gapAfterSeq, status, verification, error, reload } = useEgressAudit(runId);
  const scrollRef = useRef<HTMLDivElement>(null);
  const headingId = useId();

  const virtualizer = useVirtualizer({
    count: entries.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
  });

  const integrity = integrityMessage(status, gapAfterSeq, error, verification);

  return (
    <section className="audit" aria-labelledby={headingId} aria-busy={!ready || status === "verifying"}>
      <h2 id={headingId}>Egress audit log</h2>
      <p>{entries.length.toLocaleString()} payloads inspected</p>
      <p role="status">{blockedCount === 0 ? "No payloads blocked" : `${blockedCount} payloads blocked`}</p>

      <div role={integrity.severe ? "alert" : "status"} className={integrity.severe ? "audit-alert" : undefined}>
        {integrity.text}
        {(integrity.severe || status === "verifying") && (
          <button type="button" onClick={reload}>Reload log</button>
        )}
      </div>

      <div role="table" aria-labelledby={headingId} aria-rowcount={entries.length + 1}>
        <div role="rowgroup">
          <div role="row" aria-rowindex={1} className="audit-row audit-row--head">
            <span role="columnheader">Seq</span>
            <span role="columnheader">Time</span>
            <span role="columnheader">Provider</span>
            <span role="columnheader">Decision</span>
            <span role="columnheader" className="audit-col--wide">Bytes</span>
            <span role="columnheader" className="audit-col--wide">Payload SHA-256</span>
          </div>
        </div>
        <div ref={scrollRef} role="rowgroup" tabIndex={0} aria-label="Audit entries" className="audit-scroll">
          <div role="presentation" style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
            {virtualizer.getVirtualItems().map((v) => {
              const entry = entries[v.index];
              return <Row key={entry.seq} entry={entry} rowIndex={v.index + 2} start={v.start} />;
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
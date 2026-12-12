import { useEffect, useState, type ReactElement } from "react";
import type { Iso8601, PolicyPack } from "../contract";
import { call } from "../ipc/client";

// UTC so a deadline never shifts a day across time zones.
const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" });

function DateRow({ label, value }: { label: string; value?: Iso8601 }): ReactElement | null {
  if (!value) return null;
  const d = new Date(value);
  return (
    <>
      <dt>{label}</dt>
      <dd><time dateTime={value}>{Number.isNaN(d.getTime()) ? value : dateFmt.format(d)}</time></dd>
    </>
  );
}

export function PolicyDeadlines(): ReactElement {
  const [pack, setPack] = useState<PolicyPack | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    call("policy.get").then(
      (p) => { if (!cancelled) setPack(p); },
      (e) => { if (!cancelled) setError(String(e)); },
    );
    return () => { cancelled = true; };
  }, []);

  if (error) return <p role="alert">Policy pack unavailable: {error}</p>;
  if (!pack) return <p role="status">Loading policy pack…</p>;

  return (
    <section aria-label={`Policy pack ${pack.version}`}>
      <h2>Policy pack {pack.version}</h2>
      <ul>
        {pack.rules.map((rule) => (
          <li key={rule.id}>
            <h3>{rule.id}</h3>
            <p>
              {rule.source} · {rule.appliesTo.join(", ")} · usage: {rule.usage} · boundary: {rule.boundary}
              {rule.minKeySizeBits !== undefined && ` · key≥ ${rule.minKeySizeBits} bits`}
              {rule.maxKeySizeBits !== undefined && ` · key ≤ ${rule.maxKeySizeBits} bits`}
            </p>
            <dl>
              <DateRow label="Deprecated after" value={rule.deprecatedAfter} />
              <DateRow label="Disallowed after" value={rule.disallowedAfter} />
              <DateRow label="Migration deadline" value={rule.migrationDeadline} />
              {rule.requires?.tlsMinVersion && (<><dt>Minimum TLS</dt><dd>{rule.requires.tlsMinVersion}</dd></>)}
              {rule.requires?.requiredGroups && (<><dt>Required groups</dt><dd>{rule.requires.requiredGroups.join(", ")}</dd></>)}
            </dl>
            <p>{rule.sourceRef}</p>
            <p>
              {rule.verifiedOn
                ? <>Verified <time dateTime={rule.verifiedOn}>{rule.verifiedOn}</time></>
                : <strong>⚠ Unverified source: confirm before citing externally</strong>}
            </p>
          </li>
        ))}
      </ul>
    </section>
  );
}
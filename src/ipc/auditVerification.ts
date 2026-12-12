import type { AuditVerification } from "../contract";

export type { AuditVerification } from "../contract";

/** The IPC boundary is untyped; a malformed answer must never read as "ok". */
export function parseAuditVerification(raw: unknown): AuditVerification {
  const v = raw as Partial<AuditVerification> | null;
  const chain = v?.chain as { ok?: unknown; brokenAtSeq?: unknown } | undefined;
  const chainValid =
    chain !== undefined &&
    (chain.ok === true || (
      chain.ok === false &&
      Number.isInteger(chain.brokenAtSeq) &&
      (chain.brokenAtSeq as number) >= 1
    ));
  if (
    !v || !chainValid ||
    typeof v.degraded !== "boolean" ||
    !Number.isInteger(v.unpersistedCount) || (v.unpersistedCount as number) < 0 ||
    !Number.isInteger(v.lastSeq) || (v.lastSeq as number) < 0
  ) {
    throw new Error("Malformed egress.verify response");
  }
  return v as AuditVerification;
}
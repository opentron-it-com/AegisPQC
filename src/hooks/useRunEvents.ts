import { useEffect, useRef } from "react";
import type { IpcEvent, RunId } from "../contract";
import { subscribe } from "../ipc/client";

// The first observed seq sets the baseline, since a live subscriber may attach mid-run.
// Views needing a complete log from seq 1 (egress audit) validate their own snapshot.
export function useRunEvents(
  runId: RunId,
  onEvent: (event: IpcEvent) => void,
  onGap?: () => void,
): void {
  const onEventRef = useRef(onEvent);
  const onGapRef = useRef(onGap);
  useEffect(() => {
    onEventRef.current = onEvent;
    onGapRef.current = onGap;
  });

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    let lastSeq: number | null = null;

    subscribe((ev) => {
      if (ev.runId !== runId) return;
      if (lastSeq !== null && ev.seq <= lastSeq) return;
      const gap = lastSeq !== null && ev.seq !== lastSeq + 1;
      lastSeq = ev.seq;
      onEventRef.current(ev);
      if (gap) onGapRef.current?.();
    }).then(
      (off) => (disposed ? off() : (unlisten = off)),
      () => { /* surfaced by the snapshot fetch in the calling hook */ },
    );

    return () => { disposed = true; unlisten?.(); };
  }, [runId]);
}
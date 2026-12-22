"use client";

import { useEffect, useRef, useState } from "react";
import type { GatewayEvent, HomeDevice } from "@/lib/api";
import { addressName, gatewayDecision, howItEnded, sentBy, whatHappened } from "@/lib/describe";

type Props = {
  seq: number | null;
  home: HomeDevice[];
  readEvent: (seq: number) => Promise<GatewayEvent>;
  onClose: () => void;
};

export function EventDialog({ seq, home, readEvent, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [event, setEvent] = useState<GatewayEvent | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (seq === null) {
      dialog.current?.close();
      return;
    }
    let stale = false;
    setEvent(null);
    setFailed(false);
    dialog.current?.showModal();
    readEvent(seq).then(
      (found) => !stale && setEvent(found),
      () => !stale && setFailed(true),
    );
    return () => {
      stale = true;
    };
  }, [seq, readEvent]);

  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="event-title">
      <h2 id="event-title">Event {seq}</h2>
      {failed && <p>This event is no longer stored. A busy lab drops its oldest events.</p>}
      {event && (
        <dl>
          <dt>Time</dt>
          <dd>{new Date(event.ts).toLocaleString()}</dd>
          <dt>From</dt>
          <dd>{addressName(event.src_ip, home)}</dd>
          <dt>To</dt>
          <dd>{addressName(event.dst_ip, home)}</dd>
          <dt>Request</dt>
          <dd>{whatHappened(event)}</dd>
          <dt>Gateway</dt>
          <dd>{gatewayDecision(event)}</dd>
          <dt>Result</dt>
          <dd>{howItEnded(event)}</dd>
          {event.diverted_to && (
            <>
              <dt>Answered by</dt>
              <dd>{addressName(event.diverted_to, home)}</dd>
            </>
          )}
          <dt>Sent by</dt>
          <dd>{sentBy(event)}</dd>
          <dt>Source type</dt>
          <dd>{event.source_type === "controlled_simulation" ? "Controlled simulation" : event.source_type}</dd>
        </dl>
      )}
      <button type="button" onClick={() => dialog.current?.close()}>
        Close
      </button>
    </dialog>
  );
}

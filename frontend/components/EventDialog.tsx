"use client";

import { useEffect, useRef, useState } from "react";
import type { Device, GatewayEvent } from "@/lib/api";
import { addressName, howItEnded, sentBy, whatHappened } from "@/lib/describe";

type Props = {
  seq: number | null;
  devices: Device[];
  readEvent: (seq: number) => Promise<GatewayEvent>;
  onClose: () => void;
};

export function EventDialog({ seq, devices, readEvent, onClose }: Props) {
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
          <dd>{addressName(event.src_ip, devices)}</dd>
          <dt>To</dt>
          <dd>{addressName(event.dst_ip, devices)}</dd>
          <dt>Request</dt>
          <dd>{whatHappened(event)}</dd>
          <dt>Result</dt>
          <dd>{howItEnded(event)}</dd>
          {event.diverted_to && (
            <>
              <dt>Answered by</dt>
              <dd>{addressName(event.diverted_to, devices)}, the decoy</dd>
            </>
          )}
          <dt>Sent by</dt>
          <dd>{sentBy(event)}</dd>
          <dt>Source type</dt>
          <dd>{event.source_type}</dd>
        </dl>
      )}
      <button type="button" onClick={() => dialog.current?.close()}>
        Close
      </button>
    </dialog>
  );
}

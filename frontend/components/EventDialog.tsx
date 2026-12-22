"use client";

import { useEffect, useRef, useState } from "react";
import { ApiError, type GatewayEvent, type HomeDevice } from "@/lib/api";
import { addressName, answeredBy, gatewayDecision, howItEnded, isReal, sentBy, whatHappened } from "@/lib/describe";

type Props = {
  seq: number | null;
  home: HomeDevice[];
  readEvent: (seq: number) => Promise<GatewayEvent>;
  onClose: () => void;
};

export function EventDialog({ seq, home, readEvent, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [event, setEvent] = useState<GatewayEvent | null>(null);
  const [failed, setFailed] = useState<string | null>(null);

  useEffect(() => {
    if (seq === null) {
      dialog.current?.close();
      return;
    }
    let stale = false;
    setEvent(null);
    setFailed(null);
    dialog.current?.showModal();
    readEvent(seq).then(
      (found) => !stale && setEvent(found),
      (error: unknown) =>
        !stale &&
        setFailed(
          error instanceof ApiError && error.status === 404
            ? "This event is no longer stored. A busy lab drops its oldest events."
            : "The event could not be loaded. Close this and try again.",
        ),
    );
    return () => {
      stale = true;
    };
  }, [seq, readEvent]);

  const real = event && home.find((d) => d.ip === event.src_ip)?.real_ip;
  const answerer = event && answeredBy(event);
  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="event-title">
      <h2 id="event-title">Event {seq}</h2>
      {failed && <p role="alert">{failed}</p>}
      {event && (
        <dl>
          <dt>Time</dt>
          <dd>{new Date(event.ts).toLocaleString()}</dd>
          <dt>From</dt>
          <dd>{addressName(event.src_ip, home)}</dd>
          {real && (
            <>
              <dt>Real address</dt>
              <dd>{real}</dd>
            </>
          )}
          <dt>Asked for</dt>
          <dd>{addressName(event.dst_ip, home)}</dd>
          <dt>Request</dt>
          <dd>{whatHappened(event)}</dd>
          <dt>Gateway</dt>
          <dd>{gatewayDecision(event)}</dd>
          <dt>Result</dt>
          <dd>{howItEnded(event)}</dd>
          <dt>Answered by</dt>
          <dd>{answerer ? addressName(answerer, home) : "Nobody"}</dd>
          <dt>Sent by</dt>
          <dd>{sentBy(event)}</dd>
          <dt>Source type</dt>
          <dd>{isReal(event) ? "Real network request" : event.source_type === "controlled_simulation" ? "Controlled simulation" : event.source_type}</dd>
        </dl>
      )}
      <button type="button" onClick={() => dialog.current?.close()}>
        Close
      </button>
    </dialog>
  );
}

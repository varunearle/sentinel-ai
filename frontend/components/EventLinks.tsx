const SHOWN = 10;

type Props = { events: number[]; total?: number; onEvent: (seq: number) => void };

/** Numbers that open the stored event behind a statement. */
export function EventLinks({ events, total = events.length, onEvent }: Props) {
  if (events.length === 0) return null;
  const shown = events.slice(0, SHOWN);
  const hidden = total - shown.length;
  return (
    <span className="evidence">
      {total === 1 ? "Event" : "Events"}{" "}
      {shown.map((seq) => (
        <button key={seq} type="button" className="link" onClick={() => onEvent(seq)} aria-label={`Show event ${seq}`}>
          {seq}
        </button>
      ))}
      {hidden > 0 && ` and ${hidden} more`}
    </span>
  );
}

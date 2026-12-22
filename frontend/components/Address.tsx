import type { HomeDevice } from "@/lib/api";
import { nameOf } from "@/lib/describe";

/** Device name first, address small beside it. */
export function Address({ ip, home }: { ip: string; home: HomeDevice[] }) {
  return (
    <span className="address">
      {nameOf(ip, home)} <small>{ip}</small>
    </span>
  );
}

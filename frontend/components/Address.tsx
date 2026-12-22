import type { HomeDevice } from "@/lib/api";
import { nameOf } from "@/lib/describe";

/** Device name first, address small beside it. */
export function Address({ ip, home }: { ip: string; home: HomeDevice[] }) {
  const real = home.find((d) => d.ip === ip)?.real_ip;
  return (
    <span className="address">
      {nameOf(ip, home)} <small>{real ? `${real}, in the home ${ip}` : ip}</small>
    </span>
  );
}

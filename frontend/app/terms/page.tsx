import type { Metadata } from "next";

export const metadata: Metadata = { title: "Terms | SENTINEL AI" };

export default function Terms() {
  return (
    <div className="prose">
      <h1>Terms</h1>
      <ul>
        <li>This is a demo of a simulated home. Nothing here connects to, scans or protects a real device.</li>
        <li>Device models, firmware versions and passwords are invented for the simulation.</li>
        <li>Results describe the simulation only. They are not a security audit of any product or home.</li>
        <li>Do not try to overload the service or reach another visitor&apos;s lab.</li>
        <li>The demo is provided as is. It may change, reset or go offline at any time.</li>
      </ul>
    </div>
  );
}

import type { Metadata, Viewport } from "next";
import { Atkinson_Hyperlegible_Next } from "next/font/google";
import Link from "next/link";
import type { ReactNode } from "react";
import "./globals.css";

// Made for legibility, which matters on a classroom projector. Next.js serves it from this site.
const font = Atkinson_Hyperlegible_Next({ subsets: ["latin"], display: "swap", variable: "--font" });

export const metadata: Metadata = {
  title: "SENTINEL AI",
  description: "A simulated smart home with a decoy camera that catches attackers.",
};
export const viewport: Viewport = { themeColor: "#12232e" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={font.variable}>
      <body>
        <a className="skip" href="#main">
          Skip to content
        </a>
        <header className="top">
          <Link href="/" className="brand">
            SENTINEL AI
          </Link>
          <nav aria-label="Pages">
            <Link href="/">Dashboard</Link>
            <Link href="/results">Results</Link>
          </nav>
          <span className="simulated sim-text">Controlled simulation. No real devices.</span>
          <span className="simulated live-text">Live: real network traffic. Lock and bulb are software devices.</span>
        </header>
        <main id="main">{children}</main>
        <footer>
          <Link href="/privacy">Privacy</Link>
          <Link href="/terms">Terms</Link>
        </footer>
      </body>
    </html>
  );
}

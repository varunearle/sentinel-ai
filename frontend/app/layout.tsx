import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "SENTINEL AI",
  description: "A simulated smart home with a decoy camera that catches attackers.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header className="top">
          <Link href="/" className="brand">
            SENTINEL AI
          </Link>
          <span className="simulated">Controlled simulation. No real devices.</span>
        </header>
        <main>{children}</main>
        <footer>
          <Link href="/privacy">Privacy</Link>
          <Link href="/terms">Terms</Link>
        </footer>
      </body>
    </html>
  );
}

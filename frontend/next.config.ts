import type { NextConfig } from "next";

const development = process.env.NODE_ENV === "development";
const apiUrl = process.env.NEXT_PUBLIC_API_URL;

// Fail the deployment instead of shipping a page that calls localhost.
if (process.env.VERCEL && !apiUrl) {
  throw new Error("Set NEXT_PUBLIC_API_URL to the Render address, for example https://name.onrender.com");
}
const apiOrigin = new URL(apiUrl ?? "http://localhost:8000").origin;

const policy = [
  "default-src 'self'",
  // Next.js puts its page data in inline scripts.
  `script-src 'self' 'unsafe-inline'${development ? " 'unsafe-eval'" : ""}`,
  "style-src 'self' 'unsafe-inline'",
  `connect-src 'self' ${apiOrigin}${development ? " ws:" : ""}`,
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ");

const config: NextConfig = {
  poweredByHeader: false,
  headers: async () => [
    {
      source: "/(.*)",
      headers: [
        { key: "Content-Security-Policy", value: policy },
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "Referrer-Policy", value: "no-referrer" },
      ],
    },
  ],
};

export default config;

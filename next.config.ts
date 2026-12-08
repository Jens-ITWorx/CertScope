import type { NextConfig } from "next";

// The page Content-Security-Policy is nonce-based and set per request in
// proxy.ts. Non-page responses (API JSON, static assets) get a locked-down
// fallback policy here, since they never need to run scripts.
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-DNS-Prefetch-Control", value: "off" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
  // Ignored by browsers over plain HTTP; effective once served through an HTTPS proxy.
  { key: "Strict-Transport-Security", value: "max-age=31536000" },
];

const nonPageCsp = { key: "Content-Security-Policy", value: "default-src 'none'; frame-ancestors 'none'; base-uri 'none'" };

const nextConfig = {
  output: "standalone",
  poweredByHeader: false,
  // CertScope serves no remote or user-supplied images; disabling the optimizer
  // removes the /_next/image attack surface entirely.
  images: { unoptimized: true },
  async headers() {
    return [
      { source: "/(.*)", headers: securityHeaders },
      { source: "/api/(.*)", headers: [nonPageCsp] },
    ];
  },
} satisfies NextConfig;

export default nextConfig;

import "./globals.css";
import type { Metadata, Viewport } from "next";
import { connection } from "next/server";

export const metadata: Metadata = {
  title: {
    default: "CertScope — Domain posture inspector",
    template: "%s · CertScope",
  },
  description: "Explainable DNS, TLS and HTTP posture inspection for one public hostname.",
  applicationName: "CertScope",
  icons: {
    icon: [{ url: "/favicon.ico", sizes: "any" }, { url: "/icon.svg", type: "image/svg+xml" }],
  },
};

export const viewport: Viewport = {
  themeColor: "#07131f",
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // The nonce CSP from proxy.ts is applied during request-time rendering only;
  // a statically prerendered page would carry scripts without the nonce.
  await connection();
  return <html lang="en"><body>{children}</body></html>;
}

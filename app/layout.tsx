import "./globals.css";
import type { Metadata, Viewport } from "next";
import { connection } from "next/server";
import localFont from "next/font/local";
import { GeistMono } from "geist/font/mono";

// One family in two voices. Stack Sans Notch, whose letters have pieces missing as
// the seal does, sets names and scores; its plain sibling sets every other word.
const textFont = localFont({ src: "../node_modules/@fontsource-variable/stack-sans-text/files/stack-sans-text-latin-wght-normal.woff2", weight: "200 700", variable: "--font-stack-text", display: "swap" });
const notchFont = localFont({ src: "../node_modules/@fontsource-variable/stack-sans-notch/files/stack-sans-notch-latin-wght-normal.woff2", weight: "200 700", variable: "--font-stack-notch", display: "swap" });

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
  themeColor: "#e9efeb",
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // The nonce CSP from proxy.ts is applied during request-time rendering only;
  // a statically prerendered page would carry scripts without the nonce.
  await connection();
  return <html lang="en" className={`${textFont.variable} ${notchFont.variable} ${GeistMono.variable}`}><body>{children}</body></html>;
}

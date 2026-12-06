import type { Metadata, Viewport } from "next";
import "./globals.css";

export const viewport: Viewport = {
  themeColor: "#020617",
};

export const metadata: Metadata = {
  metadataBase: new URL(
    process.env.NEXT_PUBLIC_APP_URL || "http://localhost:3000",
  ),
  applicationName: "USHAR AI",
  title: "USHAR AI — Unified Scam Hunting & Autonomous Response",
  description:
    "One Step Ahead of Scammers. Privacy-first multi-modal scam defense platform in English and Tamil. Detect. Explain. Contain.",
  icons: {
    icon: [
      { url: "/favicon.ico", sizes: "any" },
      { url: "/icon.svg", type: "image/svg+xml" },
      { url: "/favicon-32x32.png", sizes: "32x32", type: "image/png" },
      { url: "/favicon-16x16.png", sizes: "16x16", type: "image/png" },
    ],
    apple: [{ url: "/apple-icon.png", sizes: "180x180", type: "image/png" }],
    shortcut: ["/favicon.ico"],
  },
  openGraph: {
    title: "USHAR AI — One Step Ahead of Scammers",
    description:
      "Unified Scam Hunting & Autonomous Response. Real-time multi-modal threat forensics in English and Tamil.",
    images: [
      {
        url: "/og-image.png",
        width: 1200,
        height: 630,
        alt: "USHAR AI — One Step Ahead of Scammers",
      },
    ],
  },
  twitter: {
    card: "summary_large_image",
    title: "USHAR AI — One Step Ahead of Scammers",
    description:
      "Unified Scam Hunting & Autonomous Response. Detect. Explain. Contain.",
    images: ["/og-image.png"],
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-slate-950 font-sans text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}

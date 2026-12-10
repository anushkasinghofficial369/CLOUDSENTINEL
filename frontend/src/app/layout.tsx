import type { Metadata } from "next";
import "./globals.css";
import { AppProviders } from "@/components/providers";

export const metadata: Metadata = {
  title: "CloudSentinel · Cloud Identity Threat Detection & Attack-Path Intelligence",
  description:
    "Enterprise Cloud Identity Threat Detection, OCSF v1.1 Normalization, Deterministic Detection Engine, and AWS IAM Attack-Path Intelligence Platform.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body>
        <AppProviders>{children}</AppProviders>
      </body>
    </html>
  );
}

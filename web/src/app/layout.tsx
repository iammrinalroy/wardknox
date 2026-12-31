import type { Metadata } from "next";
import "./globals.css";
import { AppShell } from "@/components/AppShell";

export const metadata: Metadata = {
  title: "Wardknox — AI Server Security Platform",
  description:
    "Lightweight Rust agents (Ubuntu & Windows) with deterministic blocking, LLM incident triage, and real-time multi-channel alerts.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}

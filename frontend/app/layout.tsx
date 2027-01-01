import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = { title: "Posture Auditor", description: "Live web security posture workbench" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (<html lang="en"><body>{children}</body></html>);
}

import type { Metadata, Viewport } from "next";
import { Figtree } from "next/font/google";
import type { ReactNode } from "react";
import "./style.css";

const font = Figtree({ subsets: ["latin"], display: "swap" });
const description = "A free Windows app that shows which folders, apps and files are filling your drive, and helps you clear them safely.";

export const metadata: Metadata = {
  title: "Storage viewer: what's eating my storage?",
  description,
  openGraph: { title: "What's eating my storage?", description, type: "website" },
};
export const viewport: Viewport = { colorScheme: "light dark" };

export default function Layout({ children }: { children: ReactNode }) {
  return <html lang="en"><body className={font.className}>{children}</body></html>;
}

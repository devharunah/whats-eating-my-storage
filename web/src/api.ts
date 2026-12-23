import { useEffect, useState } from "react";

export type Row = {
  name: string; path: string; dir: boolean; size: number; shared: number;
  files: number; mod: number; group: string; denied: boolean;
};
export type Bin = { size: number; items: number; max: number; off: boolean };
export type State = {
  version: string;  drive: string; home: string; total: number; free: number; bin: Bin; binError: boolean;
  loading: boolean; error: string; recycled: number;
  progress?: { files: number; dirs: number; bytes: number; current: string; seconds: number; admin: boolean };
  scan?: { when: number; seconds: number; elevated: boolean };
};
export type Overview = {
  groups: Record<string, number>; folders: Row[] | null; counted: number; used: number;
  files: number; unreadable: number; shared: number;
};
export type DirData = { self: Row; rows: Row[]; total: number; smallSize: number; smallCount: number };
export type FilesData = { rows: Row[]; count: number; folders: number; size: number };
export type AppRow = {
  name: string; publisher: string; installed: boolean; size: number; reported: boolean;
  places: { path: string; size: number; guess: boolean }[];
};
export type Suggestion = {
  id: string; title: string; what: string; effect: string; command: string; recycle: boolean; size: number;
  items: { path: string; size: number; shared: number; mod: number }[];
};
export type Check = {
  id: string; size: number; frees: number; bin: Bin; problem: string;
  items: { path: string; dir: boolean; blocked: string; warnings: string[]; size: number; files: number; linked: boolean }[];
};
export type Finding = { level: "high" | "medium" | "info"; title: string; path: string; reasons: string[]; advice: string };
export type SecurityState = {
  checking: boolean; error: string;
  report: null | { when: number; findings: Finding[]; startup: number; processes: number; ignoreKnown: boolean };
};
export type Outcome = { path: string; error: string };

// The address opened by the program ends in #token. Keep it for this tab only
// and take it out of the address bar.
const fromHash = location.hash.slice(1);
if (/^[0-9a-f]{48}$/.test(fromHash)) {
  sessionStorage.setItem("token", fromHash);
  history.replaceState(null, "", "/#/overview");
}

export class Closed extends Error {}

export async function api<T>(path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch("/api/" + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { "X-Token": sessionStorage.getItem("token") ?? "" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Closed("The storage viewer is not running. Open storage-viewer.exe again.");
  }
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}

/** Loads path, and again whenever version changes. */
export function useApi<T>(path: string, version: unknown) {
  const [got, setGot] = useState<{ path: string; data?: T; error?: string }>({ path });
  useEffect(() => {
    let live = true;
    api<T>(path).then(
      (data) => live && setGot({ path, data }),
      (e: Error) => live && setGot({ path, error: e.message }),
    );
    return () => { live = false; };
  }, [path, version]);
  return got.path === path ? got : { path };
}

export function size(n: number): string {
  if (n >= 2 ** 30) return (n / 2 ** 30).toFixed(n >= 100 * 2 ** 30 ? 0 : 1) + " GB";
  if (n >= 2 ** 20) return Math.round(n / 2 ** 20) + " MB";
  if (n > 0) return Math.max(1, Math.round(n / 1024)) + " KB";
  return "0";
}
export const count = (n: number) => n.toLocaleString("en");
export const plural = (n: number, one: string) => `${count(n)} ${one}${n === 1 ? "" : "s"}`;
export const day = (s: number) =>
  s > 0 ? new Date(s * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "";
export const parent = (p: string) => {
  const i = p.lastIndexOf("\\");
  return i <= 2 ? p.slice(0, 3) : p.slice(0, i);
};

export const groupNames: Record<string, string> = {
  video: "Videos", image: "Pictures", audio: "Audio", document: "Documents", archive: "Compressed files",
  installer: "Installers and programs", vdisk: "Virtual disks", dev: "Developer tools and caches",
  apps: "Apps and their data", system: "Windows system", bin: "Recycle Bin", other: "Everything else",
};

export const REPO = "https://github.com/devharunah/whats-eating-my-storage";
export const RELEASES = REPO + "/releases";
const FILE = "storage-viewer.exe";

export type Release = { version: string; date: string; bytes: number; sha256: string | null; url: string; notes: string };
/** "none": nothing is published yet. "unknown": GitHub could not be asked. */
export type Lookup = { state: "ok"; release: Release } | { state: "none" | "unknown" };

/** Reads GitHub's answer, accepting only this repository's own files. */
export function parseRelease(data: any): Lookup {
  const asset = Array.isArray(data?.assets) ? data.assets.find((a: any) => a?.name === FILE) : undefined;
  if (!asset || typeof data.tag_name !== "string") return { state: "none" };
  const url = String(asset.browser_download_url);
  if (!url.startsWith(RELEASES + "/download/") || !url.endsWith("/" + FILE)) return { state: "unknown" };
  const digest = /^sha256:([0-9a-f]{64})$/.exec(asset.digest ?? "");
  return {
    state: "ok",
    release: {
      version: data.tag_name,
      date: String(data.published_at ?? ""),
      bytes: Number(asset.size) || 0,
      sha256: digest?.[1] ?? null,
      url,
      notes: RELEASES + "/tag/" + encodeURIComponent(data.tag_name),
    },
  };
}

/** The newest published release. GitHub is asked at most once every 10 minutes. */
export async function latestRelease(): Promise<Lookup> {
  const api = process.env.GITHUB_API_URL ?? "https://api.github.com"; // replaced in tests
  try {
    const res = await fetch(api + "/repos/devharunah/whats-eating-my-storage/releases/latest", {
      headers: { Accept: "application/vnd.github+json", "User-Agent": "storage-viewer-site" },
      next: { revalidate: 600 },
      signal: AbortSignal.timeout(5000),
    } as RequestInit);
    if (res.status === 404) return { state: "none" };
    if (!res.ok) return { state: "unknown" };
    return parseRelease(await res.json());
  } catch {
    return { state: "unknown" };
  }
}

import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { latestRelease, parseRelease, RELEASES } from "../lib/release.ts";

const good = {
  tag_name: "v0.1.0", published_at: "2026-12-24T10:00:00Z",
  assets: [
    { name: "storage-viewer.exe.sha256", size: 80, browser_download_url: RELEASES + "/download/v0.1.0/storage-viewer.exe.sha256" },
    { name: "storage-viewer.exe", size: 7575552, digest: "sha256:" + "a".repeat(64), browser_download_url: RELEASES + "/download/v0.1.0/storage-viewer.exe" },
  ],
};
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });
const answer = (f: () => Response) => { globalThis.fetch = async () => f(); };

test("reads a release", () => {
  const r = parseRelease(good);
  assert.ok(r.state === "ok");
  assert.equal(r.release.version, "v0.1.0");
  assert.equal(r.release.sha256, "a".repeat(64));
});
test("never points at another site or repository", () => {
  for (const url of ["https://evil.example/storage-viewer.exe", "https://github.com/other/repo/releases/download/v1/storage-viewer.exe", RELEASES + ".evil.example/download/storage-viewer.exe"]) {
    const bad = { ...good, assets: [{ ...good.assets[1], browser_download_url: url }] };
    assert.equal(parseRelease(bad).state, "unknown", url);
  }
});
test("a release without the app is not offered", () => assert.equal(parseRelease({ tag_name: "v1", assets: [] }).state, "none"));
test("nothing published", async () => { answer(() => new Response("{}", { status: 404 })); assert.equal((await latestRelease()).state, "none"); });
test("GitHub is limiting requests", async () => { answer(() => new Response("{}", { status: 403 })); assert.equal((await latestRelease()).state, "unknown"); });
test("GitHub is unreachable", async () => { answer(() => { throw new Error("offline"); }); assert.equal((await latestRelease()).state, "unknown"); });
test("an unreadable answer", async () => { answer(() => new Response("<html>")); assert.equal((await latestRelease()).state, "unknown"); });

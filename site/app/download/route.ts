import { latestRelease, RELEASES } from "../../lib/release";

export const dynamic = "force-dynamic";

/** Sends people to the newest app, or to the releases page if there is none. */
export async function GET() {
  const found = await latestRelease();
  return new Response(null, {
    status: 307,
    headers: { Location: found.state === "ok" ? found.release.url : RELEASES, "Cache-Control": "no-store" },
  });
}

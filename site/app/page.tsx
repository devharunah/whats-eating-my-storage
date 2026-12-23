import { latestRelease, RELEASES, REPO, type Lookup } from "../lib/release";

export const revalidate = 600;

// The picture at the top: an example drive, each block sized by its share.
const blocks = [
  ["a", "Videos", "41 GB"], ["b", "Old app versions", "32 GB"], ["c", "Games", "31 GB"], ["d", "Downloads", "26 GB"],
  ["e", "Virtual disk", "22 GB"], ["f", "Photos", "19 GB"], ["g", "Caches", "14 GB"],
];

const screens = [
  { shot: "folders", title: "Follow the space, folder by folder", alt: "A map of a user folder with blocks for AppData, Videos, Pictures and Downloads, above a list with sizes",
    text: "Bigger block, bigger folder. Open one to see what is inside, until you reach the files that matter. Hidden folders are included, because that is often where the space went." },
  { shot: "review", title: "See what’s often worth clearing", alt: "A list of suggestions such as installers in Downloads and an npm cache, each with an explanation",
    text: "Forgotten installers, caches, old app versions and project packages, each with what it is and what happens if you remove it. Nothing is ever selected for you." },
  { shot: "security", title: "Spot programs that shouldn’t be there", alt: "A security check result explaining why an unsigned startup program needs attention",
    text: "The security check looks for programs that start on their own while hidden or posing as Windows, and for places Defender has been told to ignore. It is not an antivirus, so keep yours on." },
];

const questions = [
  ["Does anything leave my computer?", "No. The app reads names, sizes and dates, and shows them in a page served by your own computer. It has no account, no analytics and no internet connection of its own."],
  ["Can it break Windows?", "It refuses to remove Windows, installed programs, virtual disks and your main folders. Everything else goes to the Recycle Bin after you confirm it. Still, read the list first: it cannot know which of your files matter to you."],
  ["Why is there an unknown publisher warning?", "The app is not code-signed yet, so Windows cannot name who made it. Compare the checksum before you open it. If Windows or your antivirus says it is malware, don’t override that. Tell us on GitHub instead."],
  ["Why can’t this website just scan my drive?", "Browsers don’t let websites look through your files, and that is a good thing. It has to be an app you choose to run."],
  ["Does it work on Mac or Linux?", "Not yet. It needs 64-bit Windows 10 or 11."],
];

function Shot({ name, alt }: { name: string; alt: string }) {
  return (
    <picture>
      <source srcSet={`/shots/${name}-dark.png`} media="(prefers-color-scheme: dark)" />
      <img src={`/shots/${name}-light.png`} alt={alt} width={1770} height={1200} loading="lazy" />
    </picture>
  );
}

function Download({ found }: { found: Lookup }) {
  // A plain link, so the browser does not fetch it before it is clicked.
  if (found.state === "ok") {
    const { version, bytes } = found.release;
    return <><a className="button" href="/download">Download for Windows</a><p>{version}, {(bytes / 2 ** 20).toFixed(1)} MB. Free, nothing to install.</p></>;
  }
  if (found.state === "none") {
    return <><a className="button" href={REPO}>See it on GitHub</a><p>The first download is on its way.</p></>;
  }
  return <><a className="button" href={RELEASES}>Get it on GitHub</a><p>Free for Windows, nothing to install.</p></>;
}

export default async function Page() {
  const found = await latestRelease();
  const release = found.state === "ok" ? found.release : null;
  return (
    <>
      <header>
        <a href="#top" className="brand">Storage viewer</a>
        <nav aria-label="Page">
          <a href="#how">How it works</a><a href="#download">Download</a><a href={REPO}>GitHub</a>
        </nav>
      </header>
      <main id="top">
        <section className="hero">
          <div className="say">
            <h1>What’s eating my storage?</h1>
            <p>Windows says “Videos” or “Apps”. Storage viewer shows you the exact folder, app and file, so you can get the space back.</p>
            <Download found={found} />
          </div>
          <div className="map" role="img" aria-label="An example drive drawn as blocks: videos 41 GB, old app versions 32 GB, games 31 GB, downloads 26 GB, a virtual disk 22 GB, photos 19 GB and caches 14 GB">
            {blocks.map(([id, name, size]) => <div key={id} className={id}><b>{size}</b><span>{name}</span></div>)}
          </div>
        </section>

        <section id="how" className="screens">
          {screens.map((s) => (
            <article key={s.shot}>
              <div><h2>{s.title}</h2><p>{s.text}</p></div>
              <Shot name={s.shot} alt={s.alt} />
            </article>
          ))}
          <p className="note">Screenshots show made-up data.</p>
        </section>

        <section className="safe">
          <h2>Removing things, without the regret</h2>
          <ol>
            <li><h3>You choose</h3><p>Tick what you want gone. The app never picks for you.</p></li>
            <li><h3>You check</h3><p>Every path is listed with its size, and with a warning if it holds a Git project or syncs with OneDrive.</p></li>
            <li><h3>You can undo it</h3><p>Items go to the Recycle Bin. Anything too big for the bin is refused, because Windows would delete it for good.</p></li>
          </ol>
        </section>

        <section id="download" className="get">
          <div>
            <h2>Download</h2>
            <Download found={found} />
            <p>Needs 64-bit Windows 10 or 11.</p>
          </div>
          <div>
            <h3>Check it before you open it</h3>
            <p>GitHub builds every release from the public code. To confirm that your copy is the same file, run this in PowerShell in your Downloads folder and compare the result:</p>
            <pre><code>Get-FileHash .\storage-viewer.exe</code></pre>
            {release?.sha256 && <p>SHA-256 for {release.version}: <code className="hash">{release.sha256}</code></p>}
            {release && <p>Released {new Date(release.date).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })}. <a href={release.notes}>What’s new in {release.version}</a></p>}
          </div>
        </section>

        <section className="faq">
          <h2>Questions</h2>
          <div>{questions.map(([q, a]) => <details key={q}><summary>{q}</summary><p>{a}</p></details>)}</div>
        </section>
      </main>
      <footer>
        <span>Free and open source, under the MIT licence.</span>
        <a href={REPO}>Source code</a><a href={REPO + "/issues"}>Report a problem</a>
      </footer>
    </>
  );
}

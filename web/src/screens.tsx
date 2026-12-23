import { useDeferredValue, useState, type ReactNode } from "react";
import {
  count, day, groupNames, parent, plural, size, useApi,
  type AppRow, type DirData, type FilesData, type Overview, type Row, type Suggestion,
} from "./api";
import { link, useApp } from "./App";
import { Treemap } from "./Treemap";

function Loaded<T>({ got, children }: { got: { data?: T; error?: string }; children: (d: T) => ReactNode }) {
  if (got.error) return <p className="empty">{got.error}</p>;
  if (!got.data) return <p className="empty">Loading…</p>;
  return children(got.data);
}

function Bar({ part }: { part: number }) {
  return <span className="meter" aria-hidden><span style={{ width: `${Math.max(part * 100, 0.5)}%` }} /></span>;
}

function Pick({ path, bytes }: { path: string; bytes: number }) {
  const { selected, toggle } = useApp();
  return <input type="checkbox" checked={selected.has(path)} onChange={() => toggle(path, bytes)} aria-label={`Select ${path}`} />;
}

function Reveal({ path }: { path: string }) {
  const { reveal } = useApp();
  return <button className="quiet" onClick={() => reveal(path)} aria-label={`Show ${path} in File Explorer`}>Show in Explorer</button>;
}

function Shared({ n }: { n: number }) {
  if (n < 2 ** 20) return null;
  return <span className="tag" title="The same files also exist at another path on this drive. Their space is counted there.">+{size(n)} shared</span>;
}

export function OverviewScreen() {
  const { state, version, open } = useApp();
  const got = useApi<Overview>("overview", version);
  const [showDenied, setShowDenied] = useState(false);
  const used = state.total - state.free;
  return (
    <>
      <section>
        <div className="hero">
          <div><strong>{size(state.free)}</strong> free of {size(state.total)}</div>
          <div className="muted">{size(used)} used</div>
        </div>
        <span className="drive" role="img" aria-label={`${Math.round((used / state.total) * 100)}% of the drive is used`}>
          <span style={{ width: `${(used / state.total) * 100}%` }} />
        </span>
        {state.bin.size >= 2 ** 20 && (
          <p>Your Recycle Bin is holding {size(state.bin.size)}. That space comes back when you empty it.{" "}
            <button onClick={() => open("bin")}>Open Recycle Bin</button></p>
        )}
      </section>
      <Loaded got={got}>{(d) => {
        const groups = Object.entries(d.groups).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]);
        const top = groups[0]?.[1] ?? 1;
        const folders = d.folders ?? [];
        const gap = d.used - d.counted;
        const linkable = ["video", "image", "audio", "document", "archive", "installer", "vdisk"];
        return (
          <>
            <div className="columns">
              <section>
                <h2>Biggest folders</h2>
                <ul className="bars">
                  {folders.map((f) => (
                    <li key={f.path}>
                      <a href={link("folders", f.path)}>{f.name}</a><span className="num">{size(f.size)}</span>
                      <Bar part={f.size / folders[0].size} />
                      <span className="path">{f.path}</span>
                    </li>
                  ))}
                </ul>
              </section>
              <section>
                <h2>What it is</h2>
                <ul className="bars">
                  {groups.map(([g, n]) => (
                    <li key={g}>
                      {linkable.includes(g) ? <a href={link("files", g)}>{groupNames[g]}</a>
                        : g === "apps" ? <a href={link("apps")}>{groupNames[g]}</a>
                        : g === "dev" ? <a href={link("review")}>{groupNames[g]}</a>
                        : <span>{groupNames[g]}</span>}
                      <span className="num">{size(n)}</span>
                      <Bar part={n / top} />
                    </li>
                  ))}
                </ul>
                <p className="muted">Each file is counted once. Videos or pictures that belong to an app count as that app.</p>
              </section>
            </div>
            <section>
              <h2>How complete this is</h2>
              <p>
                The scan found {size(d.counted)} in {count(d.files)} files. Windows reported {size(d.used)} in use at that moment
                {Math.abs(gap) < 2 ** 30 ? ", so nearly everything is accounted for."
                  : gap > 0 ? `, so ${size(gap)} is unaccounted for. This is usually restore points, folders that could not be opened, and Windows' own index of files, which is large when there are millions of them.`
                  : `, which is ${size(-gap)} less. Some system files report more space than they really use.`}
              </p>
              {d.unreadable > 0 && (
                <p>{plural(d.unreadable, "folder")} could not be opened. Rescanning as administrator reads most of them.{" "}
                  <button className="quiet" onClick={() => setShowDenied(!showDenied)}>{showDenied ? "Hide list" : "Show list"}</button></p>
              )}
              {showDenied && <Denied />}
            </section>
          </>
        );
      }}</Loaded>
    </>
  );
}

function Denied() {
  const got = useApi<string[]>("unreadable", useApp().version);
  return <Loaded got={got}>{(d) => <ul className="plain">{d.map((p) => <li key={p} className="path">{p}</li>)}</ul>}</Loaded>;
}

export function Folders({ path }: { path: string }) {
  const { version } = useApp();
  const got = useApi<DirData>("dir?path=" + encodeURIComponent(path), version);
  const parts = path.split("\\").filter(Boolean);
  const go = (p: string) => { location.hash = link("folders", p); };
  return (
    <>
      <nav className="crumbs" aria-label="Folder">
        {parts.map((p, i) => {
          const to = i === 0 ? p + "\\" : parts.slice(0, i + 1).join("\\");
          return <span key={to}>{i > 0 && <i aria-hidden>›</i>}{i === parts.length - 1 ? <b>{p}</b> : <a href={link("folders", to)}>{p}</a>}</span>;
        })}
      </nav>
      <Loaded got={got}>{(d) => (
        <>
          <p className="line"><strong>{size(d.self.size)}</strong> in {plural(d.self.files, "file")} <Shared n={d.self.shared} /> <Reveal path={path} /></p>
          {d.self.denied && <p className="notice">Windows did not allow this folder to be opened, so its size is not known.</p>}
          {d.self.size > 0 && (
            <>
              <p className="legend"><span className="key dir" /> Folder, click to open <span className="key" /> File</p>
              <Treemap data={d} onOpen={go} />
            </>
          )}
          {d.rows.length === 0 && d.smallCount === 0 ? <p className="empty">This folder is empty.</p> : (
            <div className="scroll"><table>
              <thead><tr><th><span className="sr">Select</span></th><th>Name</th><th className="num">Size</th><th /><th className="num">Files</th><th>Changed</th><th /></tr></thead>
              <tbody>
                {d.rows.map((r) => (
                  <tr key={r.path}>
                    <td><Pick path={r.path} bytes={r.size} /></td>
                    <td className="name">{r.dir ? <a href={link("folders", r.path)}>{r.name}</a> : r.name} <Shared n={r.shared} />
                      {r.denied && <span className="tag">could not open</span>}</td>
                    <td className="num">{size(r.size)}</td>
                    <td className="graph"><Bar part={r.size / (d.self.size || 1)} /></td>
                    <td className="num">{r.dir ? count(r.files) : ""}</td>
                    <td className="date">{day(r.mod)}</td>
                    <td><Reveal path={r.path} /></td>
                  </tr>
                ))}
                {d.smallCount > 0 && (
                  <tr><td /><td className="muted">{plural(d.smallCount, "file")} under 1 MB</td><td className="num">{size(d.smallSize)}</td>
                    <td className="graph"><Bar part={d.smallSize / (d.self.size || 1)} /></td><td /><td /><td /></tr>
                )}
              </tbody>
            </table></div>
          )}
          {d.total > d.rows.length && <p className="muted">Showing the {count(d.rows.length)} largest of {count(d.total)} items.</p>}
        </>
      )}</Loaded>
    </>
  );
}

export function Files({ initial }: { initial: string }) {
  const { state, version } = useApp();
  const [type, setType] = useState(initial);
  const [min, setMin] = useState("104857600");
  const [days, setDays] = useState("0");
  const [under, setUnder] = useState("");
  const [by, setBy] = useState("file");
  const [q, setQ] = useState("");
  const query = new URLSearchParams({ type, min, days, under, by, q: useDeferredValue(q) });
  const got = useApi<FilesData>("files?" + query, version);
  const places: [string, string][] = [["", "Anywhere"], ...["Desktop", "Downloads", "Documents", "Videos", "Pictures", "AppData", "OneDrive"]
    .map((n): [string, string] => [`${state.home}\\${n}`, n])];
  return (
    <>
      <div className="filters">
        <label>Type<select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">All files</option>
          {["video", "image", "audio", "document", "archive", "installer", "vdisk", "other"].map((g) => <option key={g} value={g}>{groupNames[g]}</option>)}
        </select></label>
        <label>Size<select value={min} onChange={(e) => setMin(e.target.value)}>
          <option value="0">Over 1 MB</option><option value="104857600">Over 100 MB</option><option value="1073741824">Over 1 GB</option>
        </select></label>
        <label>Last changed<select value={days} onChange={(e) => setDays(e.target.value)}>
          <option value="0">Any time</option><option value="90">Over 3 months ago</option><option value="365">Over a year ago</option>
        </select></label>
        <label>Where<select value={under} onChange={(e) => setUnder(e.target.value)}>
          {places.map(([p, n]) => <option key={n} value={p}>{n}</option>)}
        </select></label>
        <label>Show<select value={by} onChange={(e) => setBy(e.target.value)}>
          <option value="file">Single files</option><option value="folder">Folders holding them</option>
        </select></label>
        <label>Name contains<input type="search" value={q} onChange={(e) => setQ(e.target.value)} /></label>
      </div>
      <Loaded got={got}>{(d) => d.count === 0 ? <p className="empty">No files match these filters.</p> : (
        <>
          <p className="line"><strong>{size(d.size)}</strong> in {plural(d.count, "file")} across {plural(d.folders, "folder")}</p>
          <div className="scroll"><table>
            <thead><tr><th><span className="sr">Select</span></th><th>Name</th><th className="num">Size</th>{by === "folder" && <th className="num">Matching files</th>}<th>Changed</th><th /></tr></thead>
            <tbody>{d.rows.map((r) => <FileRow key={r.path} r={r} folder={by === "folder"} />)}</tbody>
          </table></div>
          {by === "file" && d.count > d.rows.length && <p className="muted">Showing the {d.rows.length} largest.</p>}
          {by === "folder" && d.folders > d.rows.length && <p className="muted">Showing the {d.rows.length} largest.</p>}
        </>
      )}</Loaded>
    </>
  );
}

function FileRow({ r, folder }: { r: Row; folder: boolean }) {
  const where = folder ? r.path : parent(r.path);
  return (
    <tr>
      {/* A folder also holds files that do not match, so it is opened, not selected, from here. */}
      <td>{!folder && <Pick path={r.path} bytes={r.size} />}</td>
      <td className="name">{folder ? <a href={link("folders", r.path)}>{r.name}</a> : r.name}
        <a className="path" href={link("folders", where)}>{where}</a></td>
      <td className="num">{size(r.size)}</td>
      {folder && <td className="num">{count(r.files)}</td>}
      <td className="date">{day(r.mod)}</td>
      <td><Reveal path={r.path} /></td>
    </tr>
  );
}

export function AppsScreen() {
  const { version, open } = useApp();
  const got = useApi<AppRow[]>("apps", version);
  return (
    <Loaded got={got}>{(all) => {
      const rows = all.filter((a) => a.size >= 20 * 2 ** 20);
      return (
        <>
          <p className="line">Programs with the folders they use. Uninstall programs through Windows, not by deleting their folders.{" "}
            <button onClick={() => open("apps")}>Open Windows' app list</button></p>
          <ul className="cards">
            {rows.map((a) => (
              <li key={a.name}>
                <div className="row">
                  <strong>{a.name}</strong>
                  {!a.installed && <span className="tag">data folder only</span>}
                  <span className="num">{size(a.size)}</span>
                </div>
                <Bar part={a.size / rows[0].size} />
                {a.reported && <p className="muted">Size reported by its installer. Its folder could not be identified.</p>}
                {a.places.map((p) => (
                  <div className="place" key={p.path}>
                    <a className="path" href={link("folders", p.path)}>{p.path}</a>
                    {p.guess && a.installed && <span className="tag" title="Matched because the folder has the same name as the app.">matched by name</span>}
                    <span className="num">{size(p.size)}</span>
                  </div>
                ))}
              </li>
            ))}
          </ul>
          <p className="muted">Microsoft Store apps are not listed here. Apps under 20 MB are hidden.</p>
        </>
      );
    }}</Loaded>
  );
}

export function ReviewScreen() {
  const { version } = useApp();
  const got = useApi<Suggestion[]>("review", version);
  return (
    <Loaded got={got}>{(d) => (
      <>
        <p className="line">Places that often hold space you can get back. Nothing is selected for you, and some of it may matter to you.</p>
        {d.length === 0 && <p className="empty">Nothing stood out in this scan.</p>}
        <ul className="cards">{d.map((s) => <Card key={s.id} s={s} />)}</ul>
      </>
    )}</Loaded>
  );
}

function Card({ s }: { s: Suggestion }) {
  const [all, setAll] = useState(false);
  const items = all ? s.items : s.items.slice(0, 4);
  return (
    <li>
      <div className="row"><strong>{s.title}</strong><span className="num">{size(s.size)}</span></div>
      <p>{s.what}</p>
      <p><b>If removed:</b> {s.effect}</p>
      {s.command && <p><b>{s.recycle ? "Or use:" : "Use instead:"}</b> <code>{s.command}</code></p>}
      {items.map((i) => (
        <div className="place" key={i.path}>
          {s.recycle && <Pick path={i.path} bytes={i.size} />}
          <a className="path" href={link("folders", /\.[a-z0-9]{2,5}$/i.test(i.path) && s.id !== "node_modules" && !/\.(cache|venv)$/.test(i.path) ? parent(i.path) : i.path)}>{i.path}</a>
          <Shared n={i.shared} />
          <span className="date">{day(i.mod)}</span>
          <span className="num">{size(i.size)}</span>
        </div>
      ))}
      {s.items.length > 4 && <button className="quiet" onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${s.items.length}`}</button>}
    </li>
  );
}

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, Closed, count, day, plural, size, type State } from "./api";
import { AppsScreen, Files, Folders, OverviewScreen, ReviewScreen } from "./screens";
import { RecycleDialog } from "./RecycleDialog";
import { SecurityScreen } from "./Security";

type Ctx = {
  state: State;
  version: string; // changes when the results do
  selected: Map<string, number>;
  toggle: (path: string, size: number) => void;
  reveal: (path: string) => void;
  open: (what: "apps" | "bin" | "storage" | "security") => void;
};
const Context = createContext<Ctx>(null!);
export const useApp = () => useContext(Context);

const tabs = [
  ["overview", "Overview"], ["folders", "Folders"], ["files", "Largest files"], ["apps", "Apps"], ["review", "Worth reviewing"], ["security", "Security check"],
] as const;

export const link = (tab: string, arg?: string) => `#/${tab}${arg ? "/" + encodeURIComponent(arg) : ""}`;

function useRoute() {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const f = () => setHash(location.hash);
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  const [, tab = "overview", arg = ""] = hash.split("/");
  return { tab: tab || "overview", arg: decodeURIComponent(arg) };
}

export function App() {
  const { tab, arg } = useRoute();
  const [state, setState] = useState<State>();
  const [fatal, setFatal] = useState("");
  const [note, setNote] = useState("");
  const [selected, setSelected] = useState(new Map<string, number>());
  const [reviewing, setReviewing] = useState(false);
  const failures = useRef(0);

  const refresh = useCallback(async () => {
    try {
      setState(await api<State>("state"));
      failures.current = 0;
      setFatal("");
    } catch (e) {
      if (!(e instanceof Closed) || ++failures.current >= 2) setFatal((e as Error).message);
    }
  }, []);
  const busy = !!state?.progress || !!state?.loading;
  useEffect(() => {
    refresh();
    const t = setInterval(refresh, busy ? 700 : 5000);
    return () => clearInterval(t);
  }, [refresh, busy]);

  const run = useCallback(async (path: string, body: unknown = {}) => {
    try {
      setNote("");
      await api(path, body);
    } catch (e) {
      setNote((e as Error).message);
    }
  }, []);
  const toggle = useCallback((path: string, n: number) => {
    setSelected((old) => {
      const m = new Map(old);
      if (!m.delete(path)) m.set(path, n);
      return m;
    });
  }, []);

  const version = `${state?.scan?.when ?? 0}-${state?.recycled ?? 0}`;
  const ctx = useMemo<Ctx | null>(() => state ? {
    state, version, selected, toggle,
    reveal: (path) => run("reveal", { Path: path }),
    open: (what) => run("open?what=" + what),
  } : null, [state, version, selected, toggle, run]);

  if (fatal) return <Center title="Storage viewer has stopped"><p>{fatal}</p></Center>;
  if (!state || !ctx) return <Center title="Opening…" />;

  const scan = async (admin: boolean) => {
    await run("scan" + (admin ? "?admin=1" : ""));
    refresh();
  };
  let picked = 0;
  for (const [p, n] of selected) {
    // Do not add an item twice when its folder is also selected.
    let inside = false;
    for (const q of selected.keys()) inside ||= q !== p && p.startsWith(q + "\\");
    if (!inside) picked += n;
  }

  return (
    <Context value={ctx}>
      <header>
        <h1>Storage viewer</h1>
        <nav aria-label="Screens">
          {tabs.map(([id, name]) => <a key={id} href={link(id)} aria-current={tab === id ? "page" : undefined}>{name}</a>)}
        </nav>
        <div className="actions">
          {state.scan && !busy && <button onClick={() => scan(false)}>Scan again</button>}
          <button className="quiet" onClick={() => run("quit").then(() => setFatal("You can close this tab."))}>Quit</button>
        </div>
      </header>

      {state.error && <p className="notice" role="alert">{state.error}</p>}
      {note && <p className="notice" role="alert">{note} <button className="quiet" onClick={() => setNote("")}>Dismiss</button></p>}
      {state.progress && <Progress p={state.progress} used={state.total - state.free} cancel={() => run("cancel")} />}

      <main className={selected.size ? "with-bar" : ""}>
        {tab === "security" ? <SecurityScreen /> : !state.scan ? (
          state.loading ? <Center title="Loading your last scan…" /> : !state.progress && (
            <Center title={`See what is filling ${state.drive.slice(0, 2)}`}>
              <p>{size(state.free)} free of {size(state.total)}. A scan reads file names and sizes only, and nothing leaves this laptop.</p>
              <button className="primary" onClick={() => scan(false)}>Scan this laptop</button>
            </Center>
          )
        ) : (
          <>
            {tab === "folders" ? <Folders path={arg || state.drive} />
              : tab === "files" ? <Files initial={arg} key={arg} />
              : tab === "apps" ? <AppsScreen />
              : tab === "review" ? <ReviewScreen />
              : <OverviewScreen />}
            <footer>
              Scanned {day(state.scan.when)} at {new Date(state.scan.when * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}
              {state.scan.elevated ? " as administrator" : ""}, in {Math.round(state.scan.seconds)} seconds.{" "}
              {!state.scan.elevated && !busy && <button className="quiet" onClick={() => scan(true)}>Rescan as administrator</button>}
              <span className="version">Storage viewer {state.version}</span>
            </footer>
          </>
        )}
      </main>

      {selected.size > 0 && (
        <div className="bar" role="region" aria-label="Selection">
          <span><strong>{plural(selected.size, "item")}</strong> selected, {size(picked)}</span>
          <button className="quiet" onClick={() => setSelected(new Map())}>Clear</button>
          <button className="primary" disabled={busy} onClick={() => setReviewing(true)}>Review and recycle…</button>
        </div>
      )}
      {reviewing && (
        <RecycleDialog
          paths={[...selected.keys()]}
          onClose={(done) => {
            setReviewing(false);
            if (done.length) {
              setSelected((old) => new Map([...old].filter(([p]) => !done.some((d) => p === d || p.startsWith(d + "\\")))));
              refresh();
            }
          }}
        />
      )}
    </Context>
  );
}

function Center({ title, children }: { title: string; children?: ReactNode }) {
  return <section className="center"><h2>{title}</h2>{children}</section>;
}

function Progress({ p, used, cancel }: { p: NonNullable<State["progress"]>; used: number; cancel: () => void }) {
  // Hard links are counted twice until the end, so this can only approximate.
  // Once it passes the used space, show activity instead of a false figure.
  const part = p.bytes < used * 0.97 ? p.bytes / used : undefined;
  return (
    <section className="progress" aria-label="Scan progress">
      <div className="row">
        <strong>{p.admin && p.dirs === 0 ? "Waiting for administrator permission…" : `Scanning${p.admin ? " as administrator" : ""}…`}</strong>
        <span>{count(p.files)} files, {size(p.bytes)}, {p.seconds} s</span>
        <button onClick={cancel}>Cancel</button>
      </div>
      <progress max={1} value={part} aria-label="Approximate progress" />
      <div className="path">{part === undefined ? "Nearly done. Finishing the last folders and making sure shared files count once." : p.current}</div>
    </section>
  );
}

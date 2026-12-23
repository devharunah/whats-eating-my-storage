import { useEffect, useState } from "react";
import { api, day, type Finding, type SecurityState } from "./api";
import { useApp } from "./App";

const names = { high: "Needs attention", medium: "Worth checking", info: "For your information" };
const icons = { high: "!", medium: "?", info: "i" };

export function SecurityScreen() {
  const { open } = useApp();
  const [s, setS] = useState<SecurityState>();
  const [error, setError] = useState("");
  const load = () => api<SecurityState>("security").then(setS, (e: Error) => setError(e.message));
  useEffect(() => { load(); }, []);
  useEffect(() => {
    if (!s?.checking) return;
    const t = setInterval(load, 1000);
    return () => clearInterval(t);
  }, [s?.checking]);

  const check = async (admin: boolean) => {
    setError("");
    try {
      await api("security/check" + (admin ? "?admin=1" : ""), {});
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  if (!s) return <p className="empty">{error || "Loading…"}</p>;
  const r = s.report;
  const serious = r?.findings.filter((f) => f.level !== "info").length ?? 0;
  return (
    <>
      <section>
        <h2>Security check</h2>
        <p>Looks for signs of malware: programs that start on their own, pose as part of Windows, use the processor heavily while hidden, or have been hidden from Defender.</p>
        <p className="muted">This is not an antivirus and can miss things. It never removes anything itself.</p>
        <p className="tools">
          <button className="primary" disabled={s.checking} onClick={() => check(false)}>{r ? "Check again" : "Check this laptop"}</button>
          <button disabled={s.checking} onClick={() => check(true)}>Full check as administrator</button>
          <button className="quiet" onClick={() => open("security")}>Open Windows Security</button>
        </p>
        {s.checking && <p role="status">Checking startup items, running programs and Defender. This takes up to a minute.</p>}
        {(error || s.error) && <p className="notice" role="alert">{error || s.error}</p>}
      </section>
      {r && !s.checking && (
        <>
          <section>
            <h2>{serious === 0 ? "No warning signs found" : serious === 1 ? "1 thing to look at" : `${serious} things to look at`}</h2>
            <p>Looked at {r.startup} startup items and {r.processes} running programs on {day(r.when)}.</p>
            {!r.ignoreKnown && (
              <p className="notice inline">This check could not see what Defender has been told to ignore, which is a common way for malware to hide. The full check as administrator can.</p>
            )}
          </section>
          <ul className="cards">{r.findings.map((f, i) => <Card key={i} f={f} />)}</ul>
        </>
      )}
    </>
  );
}

function Card({ f }: { f: Finding }) {
  const { reveal } = useApp();
  const [result, setResult] = useState("");
  const [busy, setBusy] = useState(false);
  const scan = async () => {
    setBusy(true);
    setResult("Defender is scanning it…");
    try {
      const r = await api<{ found: boolean; ignored: boolean; ignoreKnown: boolean }>("security/scan", { Path: f.path });
      setResult(
        r.found ? "Defender found a threat. Open Windows Security > Protection history to make sure it was removed."
          : r.ignored ? "Defender skipped this file because it has been told to ignore it. Remove that exclusion, then scan again."
          : r.ignoreKnown ? "Defender found no threat. That is a good sign, but not proof that it is safe."
          : "Defender found no threat, but it may have been told to ignore this file. Run the full check as administrator to find out.");
    } catch (e) {
      setResult((e as Error).message);
    }
    setBusy(false);
  };
  return (
    <li>
      <div className="row">
        <span className={"level " + f.level}><i aria-hidden>{icons[f.level]}</i>{names[f.level]}</span>
        <strong>{f.title}</strong>
      </div>
      {f.path && <p className="path">{f.path}</p>}
      {f.reasons?.length > 0 && <ul className="reasons">{f.reasons.map((x) => <li key={x}>{x}</li>)}</ul>}
      {f.advice && <p><b>What to do:</b> {f.advice}</p>}
      {f.path && (
        <p className="tools">
          <button onClick={scan} disabled={busy} title="Defender may remove the file if it finds a threat.">Scan with Defender</button>
          <button className="quiet" onClick={() => reveal(f.path)}>Show in Explorer</button>
        </p>
      )}
      {result && <p role="status">{result}</p>}
    </li>
  );
}

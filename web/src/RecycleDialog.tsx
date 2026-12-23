import { useEffect, useRef, useState } from "react";
import { api, plural, size, type Check, type Outcome } from "./api";
import { useApp } from "./App";

/** Checks the selection against the live drive, then moves it only on confirmation. */
export function RecycleDialog({ paths, onClose }: { paths: string[]; onClose: (done: string[]) => void }) {
  const { open } = useApp();
  const ref = useRef<HTMLDialogElement>(null);
  const [check, setCheck] = useState<Check>();
  const [result, setResult] = useState<Outcome[]>();
  const [moving, setMoving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const d = ref.current!;
    d.showModal();
    let live = true;
    api<Check>("trash/check", { Paths: paths }).then((c) => live && setCheck(c), (e: Error) => live && setError(e.message));
    return () => { live = false; d.close(); };
    // The selection cannot change while this is open.
  }, []);

  const move = async () => {
    setMoving(true);
    try {
      setResult(await api<Outcome[]>("trash/confirm", { ID: check!.id }));
    } catch (e) {
      setError((e as Error).message);
    }
    setMoving(false);
  };
  const close = () => { if (!moving) onClose((result ?? []).filter((r) => !r.error).map((r) => r.path)); };
  const ok = check?.items.filter((i) => !i.blocked) ?? [];
  const blocked = check?.items.filter((i) => i.blocked) ?? [];
  const failed = result?.filter((r) => r.error) ?? [];
  const moved = (result?.length ?? 0) - failed.length;

  return (
    <dialog ref={ref} aria-labelledby="dlg" onCancel={(e) => { e.preventDefault(); close(); }}>
      {result ? (
        <>
          <h2 id="dlg">{moved ? `${plural(moved, "item")} moved to the Recycle Bin` : "Nothing was moved"}</h2>
          {moved > 0 && <p>You can restore them from the bin. The space comes back only after you empty it.</p>}
          {failed.length > 0 && (
            <ul className="plain">{failed.map((f) => <li key={f.path}><span className="path">{f.path}</span><span className="why">Not completed: {f.error}</span></li>)}</ul>
          )}
        </>
      ) : (
        <>
          <h2 id="dlg">Move to the Recycle Bin?</h2>
          {!check && !error && <p>Checking the selected items. Large folders can take a minute.</p>}
          {ok.length > 0 && (
            <>
              <p><strong>{plural(ok.length, "item")}</strong>, {size(check!.size)}. Emptying the bin afterwards should free about <strong>{size(check!.frees)}</strong>.</p>
              <ul className="plain">{ok.map((i) => (
                <li key={i.path}>
                  <span className="row"><span className="path">{i.path}</span><span className="num">{size(i.size)}</span></span>
                  {i.dir && <span className="muted">Folder with {plural(i.files, "file")}</span>}
                  {i.linked && <span className="why">Its data also exists at another path, so removing it frees no space.</span>}
                  {i.warnings.map((w) => <span className="why" key={w}>{w}</span>)}
                </li>
              ))}</ul>
            </>
          )}
          {blocked.length > 0 && (
            <>
              <h3>These will be left alone</h3>
              <ul className="plain">{blocked.map((i) => <li key={i.path}><span className="path">{i.path}</span><span className="why">{i.blocked}</span></li>)}</ul>
            </>
          )}
          {check?.problem && <p className="notice">{check.problem}</p>}
        </>
      )}
      {error && <p className="notice" role="alert">{error}</p>}
      <div className="buttons">
        {(moved > 0 || check?.problem || blocked.some((b) => b.blocked.includes("Recycle Bin"))) && <button onClick={() => open("bin")}>Open Recycle Bin</button>}
        <button onClick={close} disabled={moving} autoFocus>{result ? "Done" : "Cancel"}</button>
        {!result && <button className="primary" onClick={move} disabled={!check?.id || moving || !!error}>
          {moving ? "Moving…" : "Move to Recycle Bin"}</button>}
      </div>
    </dialog>
  );
}

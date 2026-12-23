import { hierarchy, treemap, treemapSquarify } from "d3-hierarchy";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { plural, size, type DirData, type Row } from "./api";

type Leaf = { row?: Row; name: string; size: number };
const HEIGHT = 360;

/** Area shows size. Folders are blue and open on click; files are grey. */
export function Treemap({ data, onOpen }: { data: DirData; onOpen: (path: string) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [tip, setTip] = useState<{ leaf: Leaf; x: number; y: number }>();
  useLayoutEffect(() => {
    const o = new ResizeObserver(([e]) => setWidth(e.contentRect.width));
    o.observe(box.current!);
    return () => o.disconnect();
  }, []);

  const tiles = useMemo(() => {
    const shown = data.rows.filter((r) => r.size > data.self.size / 400).slice(0, 60);
    const leaves: Leaf[] = shown.map((row) => ({ row, name: row.name, size: row.size }));
    const rest = data.self.size - shown.reduce((n, r) => n + r.size, 0);
    if (rest > data.self.size / 2000) leaves.push({ name: "Smaller items", size: rest });
    const root = hierarchy<{ children?: Leaf[] } & Partial<Leaf>>({ children: leaves }).sum((d) => d.size ?? 0);
    return treemap<{ children?: Leaf[] } & Partial<Leaf>>().tile(treemapSquarify).size([width, HEIGHT]).paddingInner(2)(root).leaves();
  }, [data, width]);

  return (
    <div className="treemap" ref={box} style={{ height: HEIGHT }} onMouseLeave={() => setTip(undefined)}>
      {width > 0 && data.self.size > 0 && tiles.map((t, i) => {
        const leaf = t.data as Leaf;
        const w = t.x1 - t.x0, h = t.y1 - t.y0;
        const isDir = leaf.row?.dir;
        const label = `${leaf.name}, ${size(leaf.size)}`;
        const at = { left: t.x0, top: t.y0, width: w, height: h };
        const show = () => setTip({ leaf, x: Math.min(t.x0 + 8, Math.max(width - 260, 0)), y: t.y0 + Math.min(h, 60) });
        const text = w > 64 && h > 48 && <><b>{leaf.name}</b><span>{size(leaf.size)}</span></>;
        return isDir ? (
          <button key={leaf.row!.path} className={"tile dir" + (text ? "" : " bare")} style={at} aria-label={`Open ${label}`}
            onMouseEnter={show} onFocus={show} onBlur={() => setTip(undefined)} onClick={() => { setTip(undefined); onOpen(leaf.row!.path); }}>{text}</button>
        ) : (
          <div key={leaf.row?.path ?? "rest" + i} className={"tile" + (leaf.row ? "" : " rest") + (text ? "" : " bare")} style={at} onMouseEnter={show}>{text}</div>
        );
      })}
      {tip && (
        <div className="tip" style={{ left: tip.x, top: tip.y }}>
          <strong>{size(tip.leaf.size)}</strong> <span>{((tip.leaf.size / data.self.size) * 100).toFixed(1)}% of this folder</span>
          <div>{tip.leaf.name}</div>
          {tip.leaf.row?.dir && <span>{plural(tip.leaf.row.files, "file")}</span>}
        </div>
      )}
    </div>
  );
}

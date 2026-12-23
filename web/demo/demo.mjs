// Made-up answers for every request the screens make, for screenshots and for
// working on the UI without scanning a real computer.
const GB = 2 ** 30, MB = 2 ** 20;
const HOME = "C:\\Users\\Sam";
const now = Math.floor(Date.now() / 1000);
const ago = (days) => now - days * 86400;

// name: size in GB, or [group, { children }]
const tree = {
  Users: { Sam: {
    Videos: { "Holiday 2025": { "beach-day.mp4": 9.2, "sunset-timelapse.mov": 6.4, "boat-trip.mp4": 4.1 }, "Screen recordings": { "lecture-04.mp4": 5.2, "lecture-05.mp4": 4.8, "lecture-06.mp4": 3.9 }, "birthday.mov": 7.5 },
    Downloads: { "game-setup.iso": 14.2, "photo-backup.zip": 8.6, "office-installer.exe": 3.1, "fonts.zip": 0.4 },
    Desktop: { Projects: { "portfolio-site": { node_modules: 1.8, src: 0.1 }, "weather-app": { node_modules: 2.4, build: 0.9 }, "old-prototype": { node_modules: 1.6 } }, "wedding-edit.mp4": 11.3 },
    Pictures: { "Camera roll": 18.7, "Raw photos": 12.4 },
    Documents: { University: 2.2, Taxes: 0.3 },
    AppData: { Local: { "npm-cache": 13.6, "Video Editor": { Apps: { "5.0.1": 1.9, "5.1.0": 1.9, "5.2.0": 2.0, "5.3.2": 2.1 }, Cache: 6.8 }, Browser: 5.4, wsl: { "ext4.vhdx": 21.5 } }, Roaming: { Music: 7.7, Chat: 3.2 } },
  } },
  Windows: 24.6,
  "Program Files": { "Photo Studio": 9.8, "Game Launcher": 31.2, "Office Suite": 4.4 },
  "Program Files (x86)": 8.3,
  ProgramData: 5.9,
  "pagefile.sys": 12.0,
  "hiberfil.sys": 6.3,
};
const isFile = (n) => /\.(mp4|mov|iso|zip|exe|vhdx|sys)$/.test(n);
const total = (t) => (typeof t === "number" ? t * GB : Object.values(t).reduce((n, c) => n + total(c), 0));
const kinds = { mp4: "video", mov: "video", iso: "installer", exe: "installer", zip: "archive", vhdx: "vdisk", sys: "other" };

function row(name, path, t) {
  const dir = !isFile(name);
  const size = total(t);
  return { name, path, dir, size, shared: name === "node_modules" ? 0.6 * GB : 0, files: dir ? Math.round(size / (3 * MB)) : 1, mod: ago((path.length * 37) % 600), group: dir ? "other" : kinds[name.split(".").pop()], denied: false };
}
function find(path) {
  const parts = path.split("\\").slice(1).filter(Boolean);
  return parts.reduce((t, p) => t?.[p], tree);
}
function files(t = tree, base = "C:") {
  if (typeof t === "number") return [];
  return Object.entries(t).flatMap(([n, c]) => (isFile(n) ? [row(n, `${base}\\${n}`, c)] : files(c, `${base}\\${n}`)));
}
const at = (rel) => ({ path: `${HOME}\\${rel}`, size: total(find(`${HOME}\\${rel}`)), shared: 0, mod: ago(40) });
const used = total(tree);

const answers = {
  state: () => ({ version: "demo", drive: "C:\\", home: HOME, total: 310 * GB, free: 310 * GB - used - 9 * GB, bin: { size: 0, items: 0, max: 26 * GB, off: false }, binError: false, loading: false, error: "", recycled: 0, scan: { when: now - 600, seconds: 94, elevated: false } }),
  overview: () => ({
    groups: { apps: 88 * GB, video: 52.4 * GB, image: 31.1 * GB, system: 42.9 * GB, dev: 19.4 * GB, vdisk: 21.5 * GB, installer: 17.3 * GB, archive: 9 * GB, document: 2.5 * GB, other: 1.0 * GB },
    folders: ["Users\\Sam\\Videos", "Program Files", "Users\\Sam\\Pictures", "Users\\Sam\\Downloads", "Windows", "Users\\Sam\\AppData\\Local\\wsl", "Users\\Sam\\Desktop", "Users\\Sam\\AppData\\Local\\Video Editor", "Users\\Sam\\AppData\\Local\\npm-cache"]
      .map((p) => row(p.split("\\").pop(), `C:\\${p}`, find(`C:\\${p}`))).sort((a, b) => b.size - a.size),
    counted: used, used: used + 9 * GB, files: 812440, unreadable: 41, shared: 1.8 * GB,
  }),
  dir: (q) => {
    const path = q.get("path"), t = find(path);
    if (t === undefined) return null;
    const rows = typeof t === "number" ? [] : Object.entries(t).map(([n, c]) => row(n, `${path.replace(/\\$/, "")}\\${n}`, c)).sort((a, b) => b.size - a.size);
    return { self: row(path.split("\\").pop() || path, path, t), rows, total: rows.length, smallSize: typeof t === "number" ? t * GB : 0, smallCount: typeof t === "number" ? Math.round(t * 340) : 0 };
  },
  files: (q) => {
    let rows = files().filter((r) => (!q.get("type") || r.group === q.get("type")) && r.size >= +q.get("min") && r.name.includes(q.get("q").toLowerCase()) && (!q.get("under") || r.path.startsWith(q.get("under")))).sort((a, b) => b.size - a.size);
    return { rows, count: rows.length, folders: new Set(rows.map((r) => r.path.replace(/\\[^\\]+$/, ""))).size, size: rows.reduce((n, r) => n + r.size, 0) };
  },
  apps: () => [["Game Launcher", "C:\\Program Files\\Game Launcher"], ["Video Editor", `${HOME}\\AppData\\Local\\Video Editor`], ["Photo Studio", "C:\\Program Files\\Photo Studio"], ["Music", `${HOME}\\AppData\\Roaming\\Music`], ["Browser", `${HOME}\\AppData\\Local\\Browser`]]
    .map(([name, path]) => ({ name, publisher: "", installed: true, size: total(find(path)), reported: false, places: [{ path, size: total(find(path)), guess: path.includes("AppData") }] })).sort((a, b) => b.size - a.size),
  review: () => [
    { id: "npm", title: "npm download cache", what: "Copies of packages npm has downloaded before.", effect: "npm downloads them again when needed. Your projects keep working.", command: "npm cache clean --force", recycle: true, items: [at("AppData\\Local\\npm-cache")] },
    { id: "installers", title: "Installers and archives in Downloads", what: "Setup files, disc images and compressed files you downloaded.", effect: "Usually not needed once installed or unpacked. Keep any you cannot download again.", command: "", recycle: true, items: ["game-setup.iso", "photo-backup.zip", "office-installer.exe"].map((n) => at("Downloads\\" + n)) },
    { id: "versions", title: "Folders holding several app versions", what: "Some apps keep old versions of themselves after updating.", effect: "Usually only the newest is needed, but that depends on the app. Open the folder to compare, and prefer reinstalling the app.", command: "", recycle: false, items: [at("AppData\\Local\\Video Editor\\Apps")] },
    { id: "node_modules", title: "Project packages (node_modules)", what: "Packages installed inside each JavaScript project. The date helps spot projects you no longer work on.", effect: "Run the project's install command again before using it.", command: "", recycle: true, items: ["weather-app", "portfolio-site", "old-prototype"].map((n) => at(`Desktop\\Projects\\${n}\\node_modules`)) },
  ].map((s) => ({ ...s, size: s.items.reduce((n, i) => n + i.size, 0) })).sort((a, b) => b.size - a.size),
  unreadable: () => ["C:\\Windows\\CSC", "C:\\System Volume Information"],
  security: () => ({ checking: false, error: "", report: { when: now, startup: 24, processes: 187, ignoreKnown: true, findings: [
    { level: "high", title: "Windows Update Helper starts with Windows", path: `${HOME}\\AppData\\Local\\Helper\\WinUpdateSvc.exe`, reasons: ["It is not signed, so there is no proof of who made it.", "Its name looks like part of Windows, but it is not.", "It is kept in a folder any program can write to.", "It is hidden from the normal list of scheduled tasks."], advice: "If you do not recognise it, scan it with Defender. Do not open it." },
    { level: "info", title: "Defender ignores 2 other places", path: "", reasons: ["Developer tools often add their own folders. Nothing in these is checked:", `${HOME}\\Desktop\\Projects`, `${HOME}\\.gradle`], advice: "Remove any you do not recognise, under Exclusions in Windows Security." },
  ] } }),
};

export const demo = () => ({
  name: "demo-data",
  configureServer(server) {
    server.middlewares.use("/api/", (req, res) => {
      const url = new URL(req.url, "http://demo");
      const body = req.method === "GET" ? answers[url.pathname.slice(1)]?.(url.searchParams) : true;
      res.setHeader("Content-Type", "application/json");
      res.statusCode = body ? 200 : 404;
      res.end(JSON.stringify(body ?? { error: "Not in the demo." }));
    });
  },
});

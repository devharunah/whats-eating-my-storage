// Package api serves the UI and its data on this laptop only.
package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"storageviewer/internal/classify"
	"storageviewer/internal/insight"
	"storageviewer/internal/scan"
	"storageviewer/internal/security"
	"storageviewer/internal/trash"
)

// Shell is what the server needs from Windows; tests replace it.
type Shell interface {
	Reveal(path string) error
	OpenURI(uri string) error
	// Elevate runs a scan as administrator and returns when it is finished.
	Elevate(ctx context.Context, p *scan.Progress) error
	Facts(ctx context.Context, admin bool) ([]byte, error)
	DefenderScan(ctx context.Context, path string) (found bool, err error)
}

// Server holds the current scan and answers the UI.
type Server struct {
	Version string
	Token   string
	Host    string // 127.0.0.1:port
	Drive   string
	Home    string
	File    string // saved scan
	UI      fs.FS
	Shell   Shell
	Quit    func()

	lastSeen atomic.Int64

	mu       sync.RWMutex
	res      *scan.Result
	guard    *trash.Guard
	apps     []insight.App
	review   []insight.Suggestion
	progress *scan.Progress
	cancel   context.CancelFunc
	started  time.Time
	admin    bool
	loading  bool
	lastErr  string
	recycled int64
	pending  map[string]pending

	checking bool
	checkErr string
	report   *security.Report
}

type pending struct {
	items []trash.Item
	at    time.Time
}

// NewToken returns a random secret for one run.
func NewToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Idle is the time since the UI last asked for anything.
func (s *Server) Idle() time.Duration { return time.Since(time.Unix(s.lastSeen.Load(), 0)) }

// Busy reports whether a scan is running.
func (s *Server) Busy() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.progress != nil || s.loading || s.checking
}

// LoadSaved shows the previous scan, if any.
func (s *Server) LoadSaved() {
	s.mu.Lock()
	s.loading = true
	s.mu.Unlock()
	r, err := scan.Load(s.File)
	if err == nil && len(r.Dirs) > 0 {
		s.set(r)
	}
	s.mu.Lock()
	s.loading = false
	s.mu.Unlock()
}

func (s *Server) set(r *scan.Result) {
	installed := insight.InstalledApps()
	apps := insight.Apps(r, installed, s.Home)
	review := insight.Review(r, s.Home)
	g := &trash.Guard{Drive: s.Drive, Home: s.Home, Own: []string{filepath.Dir(s.File)}}
	if exe, err := os.Executable(); err == nil {
		g.Own = append(g.Own, exe)
	}
	for _, a := range installed {
		g.Apps = append(g.Apps, a.Location)
	}
	s.mu.Lock()
	s.res, s.apps, s.review, s.guard, s.recycled = r, apps, review, g, 0
	s.pending = map[string]pending{}
	s.mu.Unlock()
}

// StartScan begins a scan unless one is running.
func (s *Server) StartScan(admin bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.progress != nil || s.loading {
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &scan.Progress{}
	s.progress, s.cancel, s.started, s.admin, s.lastErr = p, cancel, time.Now(), admin, ""
	go func() {
		defer cancel()
		var r *scan.Result
		var err error
		if admin {
			if err = s.Shell.Elevate(ctx, p); err == nil {
				r, err = scan.Load(s.File)
			}
		} else {
			r, err = scan.Run(ctx, s.Drive, p)
		}
		msg := ""
		if err == nil {
			s.set(r)
			if !admin {
				if e := r.Save(s.File); e != nil {
					msg = "The scan worked but could not be saved for next time: " + e.Error()
				}
			}
		} else if ctx.Err() == nil {
			msg = err.Error()
		}
		s.mu.Lock()
		s.progress, s.cancel, s.lastErr = nil, nil, msg
		s.mu.Unlock()
	}()
	return true
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// Handler returns the whole site.
func (s *Server) Handler() http.Handler {
	s.lastSeen.Store(time.Now().Unix())
	api := http.NewServeMux()
	read := func(f func(http.ResponseWriter, *http.Request, *scan.Result)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			s.mu.RLock()
			defer s.mu.RUnlock()
			if s.res == nil {
				fail(w, http.StatusConflict, "Nothing has been scanned yet.")
				return
			}
			f(w, r, s.res)
		}
	}
	api.HandleFunc("GET /api/state", s.state)
	api.HandleFunc("GET /api/overview", read(s.overview))
	api.HandleFunc("GET /api/dir", read(s.dir))
	api.HandleFunc("GET /api/files", read(s.files))
	api.HandleFunc("GET /api/apps", read(func(w http.ResponseWriter, _ *http.Request, _ *scan.Result) { reply(w, s.apps) }))
	api.HandleFunc("GET /api/review", read(func(w http.ResponseWriter, _ *http.Request, _ *scan.Result) { reply(w, s.review) }))
	api.HandleFunc("GET /api/unreadable", read(func(w http.ResponseWriter, _ *http.Request, r *scan.Result) { reply(w, r.Unreadable()) }))
	api.HandleFunc("POST /api/scan", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]bool{"started": s.StartScan(r.URL.Query().Get("admin") == "1")})
	})
	api.HandleFunc("POST /api/cancel", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		if s.cancel != nil {
			s.cancel()
		}
		s.mu.RUnlock()
		reply(w, true)
	})
	api.HandleFunc("GET /api/security", s.securityState)
	api.HandleFunc("POST /api/security/check", s.securityCheck)
	api.HandleFunc("POST /api/security/scan", s.securityScan)
	api.HandleFunc("POST /api/reveal", s.reveal)
	api.HandleFunc("POST /api/open", s.open)
	api.HandleFunc("POST /api/trash/check", s.trashCheck)
	api.HandleFunc("POST /api/trash/confirm", s.trashConfirm)
	api.HandleFunc("POST /api/quit", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, true)
		time.AfterFunc(300*time.Millisecond, s.Quit)
	})

	static := http.FileServerFS(s.UI)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		// The Host check stops other sites from reaching us through DNS tricks.
		if r.Host != s.Host {
			fail(w, http.StatusForbidden, "wrong host")
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			static.ServeHTTP(w, r)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+s.Host {
			fail(w, http.StatusForbidden, "wrong origin")
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.Token)) != 1 {
			fail(w, http.StatusUnauthorized, "This page is from an earlier run. Close it and open the storage viewer again.")
			return
		}
		s.lastSeen.Store(time.Now().Unix())
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		api.ServeHTTP(w, r)
	})
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	total, free, _ := scan.Usage(s.Drive)
	bin, binErr := trash.QueryBin(s.Drive)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]any{"version": s.Version, "drive": s.Drive, "home": s.Home, "total": total, "free": free, "bin": bin, "binError": binErr != nil,
		"loading": s.loading, "error": s.lastErr, "recycled": s.recycled}
	if p := s.progress; p != nil {
		cur, _ := p.Current.Load().(string)
		out["progress"] = map[string]any{"files": p.Files.Load(), "dirs": p.Dirs.Load(), "bytes": p.Bytes.Load(), "current": cur,
			"seconds": int(time.Since(s.started).Seconds()), "admin": s.admin}
	}
	if s.res != nil {
		out["scan"] = map[string]any{"when": s.res.When.Unix(), "seconds": s.res.Took.Seconds(), "elevated": s.res.Elevated}
	}
	reply(w, out)
}

type row struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Dir    bool   `json:"dir"`
	Size   int64  `json:"size"`
	Shared int64  `json:"shared"`
	Files  int64  `json:"files"`
	Mod    int64  `json:"mod"`
	Group  string `json:"group"`
	Denied bool   `json:"denied"`
}

func dirRow(r *scan.Result, d int32) row {
	x := &r.Dirs[d]
	return row{x.Name, r.Path(d), true, x.Size, x.Shared, x.Files, x.Mod, classify.Names[x.Zone], x.Denied}
}

func fileRow(r *scan.Result, f int32) row {
	x := &r.Files[f]
	o := row{x.Name, r.FilePath(f), false, x.Size, 0, 1, x.Mod, classify.Names[x.Type], false}
	if x.Shared {
		o.Size, o.Shared = 0, x.Size
	}
	return o
}

func (s *Server) overview(w http.ResponseWriter, _ *http.Request, r *scan.Result) {
	groups := map[string]int64{}
	for i, n := range r.Groups {
		groups[classify.Names[i]] = n
	}
	// Biggest folders worth opening: step through folders that mostly hold
	// one other folder, so "Users" does not hide what is inside it.
	var big []row
	var walk func(d int32)
	walk = func(d int32) {
		x := &r.Dirs[d]
		if x.Gone || x.Size < 1<<30 {
			return
		}
		var top int64
		for _, k := range r.Children(d) {
			if !r.Dirs[k].Gone {
				top = max(top, r.Dirs[k].Size)
			}
		}
		depth := r.Depth(d)
		container := depth == 0 || strings.EqualFold(r.Path(d), filepath.Dir(s.Home)) || strings.EqualFold(r.Path(d), s.Home) ||
			strings.EqualFold(r.Path(d), filepath.Join(s.Home, "AppData")) || strings.EqualFold(r.Path(d), filepath.Join(s.Home, `AppData\Local`)) ||
			top > x.Size*85/100 && depth < 6 && x.Zone != classify.Dev
		if !container {
			big = append(big, dirRow(r, d))
			return
		}
		n := len(big)
		for _, k := range r.Children(d) {
			walk(k)
		}
		if len(big) == n && depth > 0 {
			big = append(big, dirRow(r, d))
		}
	}
	walk(0)
	sort.Slice(big, func(a, b int) bool { return big[a].Size > big[b].Size })
	big = big[:min(len(big), 12)]
	unreadable := 0
	for i := range r.Dirs {
		if r.Dirs[i].Denied {
			unreadable++
		}
	}
	reply(w, map[string]any{"groups": groups, "folders": big, "counted": r.Dirs[0].Size + s.recycled,
		"used": r.Total - r.Free, "files": r.Dirs[0].Files, "unreadable": unreadable, "shared": r.Dirs[0].Shared})
}

func (s *Server) dir(w http.ResponseWriter, q *http.Request, r *scan.Result) {
	path := q.URL.Query().Get("path")
	if path == "" {
		path = r.Dirs[0].Name
	}
	d := r.Find(path)
	if d < 0 {
		fail(w, http.StatusNotFound, "That folder is not in the last scan.")
		return
	}
	rows := []row{}
	for _, k := range r.Children(d) {
		if !r.Dirs[k].Gone {
			rows = append(rows, dirRow(r, k))
		}
	}
	from, to := r.FilesIn(d)
	for f := from; f < to; f++ {
		if !r.Files[f].Gone {
			rows = append(rows, fileRow(r, f))
		}
	}
	sort.SliceStable(rows, func(a, b int) bool {
		if rows[a].Size != rows[b].Size {
			return rows[a].Size > rows[b].Size
		}
		return rows[a].Shared > rows[b].Shared
	})
	total := len(rows)
	rows = rows[:min(total, 500)]
	x := &r.Dirs[d]
	reply(w, map[string]any{"self": dirRow(r, d), "rows": rows, "total": total, "smallSize": x.SmallSize, "smallCount": x.SmallCount})
}

func (s *Server) files(w http.ResponseWriter, q *http.Request, r *scan.Result) {
	v := q.URL.Query()
	typ, hasTyp := classify.Parse(v.Get("type"))
	minSize, _ := strconv.ParseInt(v.Get("min"), 10, 64)
	days, _ := strconv.Atoi(v.Get("days"))
	cut := time.Now().AddDate(0, 0, -days).Unix()
	name := strings.ToLower(v.Get("q"))
	under := int32(0)
	if p := v.Get("under"); p != "" {
		if under = r.Find(p); under < 0 {
			fail(w, http.StatusNotFound, "That folder is not in the last scan.")
			return
		}
	}
	var hits []int32
	var sum int64
	perDir := map[int32]*row{}
	for i := range r.Files {
		f := &r.Files[i]
		if f.Gone || f.Shared || f.Size < minSize || hasTyp && f.Type != typ || days > 0 && f.Mod > cut ||
			name != "" && !strings.Contains(strings.ToLower(f.Name), name) || under > 0 && !r.Under(f.Dir, under) || r.IsGone(f.Dir) {
			continue
		}
		hits = append(hits, int32(i))
		sum += f.Size
		g := perDir[f.Dir]
		if g == nil {
			g = &row{Dir: true, Group: classify.Names[r.Dirs[f.Dir].Zone]}
			perDir[f.Dir] = g
		}
		g.Size += f.Size
		g.Files++
		g.Mod = max(g.Mod, f.Mod)
	}
	rows := []row{}
	if v.Get("by") == "folder" {
		ids := make([]int32, 0, len(perDir))
		for d := range perDir {
			ids = append(ids, d)
		}
		sort.Slice(ids, func(a, b int) bool { return perDir[ids[a]].Size > perDir[ids[b]].Size })
		for _, d := range ids[:min(len(ids), 300)] {
			g := *perDir[d]
			g.Name, g.Path = r.Dirs[d].Name, r.Path(d)
			rows = append(rows, g)
		}
	} else {
		sort.Slice(hits, func(a, b int) bool { return r.Files[hits[a]].Size > r.Files[hits[b]].Size })
		for _, f := range hits[:min(len(hits), 300)] {
			rows = append(rows, fileRow(r, f))
		}
	}
	reply(w, map[string]any{"rows": rows, "count": len(hits), "folders": len(perDir), "size": sum})
}

func (s *Server) reveal(w http.ResponseWriter, r *http.Request) {
	var in struct{ Path string }
	if json.NewDecoder(r.Body).Decode(&in) != nil || !filepath.IsAbs(in.Path) || strings.ContainsAny(in.Path, "\"\n\r") || !strings.EqualFold(filepath.VolumeName(in.Path)+`\`, s.Drive) {
		fail(w, http.StatusBadRequest, "That path cannot be opened.")
		return
	}
	if _, err := os.Lstat(in.Path); err != nil {
		fail(w, http.StatusNotFound, "It is no longer there. Scan again to refresh.")
		return
	}
	if err := s.Shell.Reveal(in.Path); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	reply(w, true)
}

var uris = map[string]string{"apps": "ms-settings:appsfeatures", "bin": "shell:RecycleBinFolder", "storage": "ms-settings:storagesense", "security": "windowsdefender://threat"}

func (s *Server) open(w http.ResponseWriter, r *http.Request) {
	uri, ok := uris[r.URL.Query().Get("what")]
	if !ok {
		fail(w, http.StatusBadRequest, "unknown page")
		return
	}
	if err := s.Shell.OpenURI(uri); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	reply(w, true)
}

func (s *Server) trashCheck(w http.ResponseWriter, r *http.Request) {
	var in struct{ Paths []string }
	if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Paths) == 0 || len(in.Paths) > 500 {
		fail(w, http.StatusBadRequest, "Select between 1 and 500 items.")
		return
	}
	s.mu.RLock()
	g := s.guard
	s.mu.RUnlock()
	if g == nil {
		fail(w, http.StatusConflict, "Nothing has been scanned yet.")
		return
	}
	// An item inside another selected folder goes along with that folder.
	sort.Slice(in.Paths, func(a, b int) bool { return len(in.Paths[a]) < len(in.Paths[b]) })
	var paths []string
	for _, p := range in.Paths {
		nested := false
		for _, q := range paths {
			nested = nested || len(p) >= len(q) && strings.EqualFold(p[:len(q)], q) && (len(p) == len(q) || p[len(q)] == '\\')
		}
		if !nested {
			paths = append(paths, p)
		}
	}
	bin, err := trash.QueryBin(s.Drive)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	items := make([]trash.Item, 0, len(paths))
	var ok []trash.Item
	var sum int64
	for _, p := range paths {
		it := g.Inspect(r.Context(), p)
		if it.Blocked == "" {
			if why := bin.Fits(it.Size); why != "" {
				it.Blocked = why
			} else {
				ok = append(ok, it)
				sum += it.Size
			}
		}
		items = append(items, it)
	}
	tooMuch := ""
	if len(ok) > 0 {
		tooMuch = bin.Fits(sum)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	var free int64
	if s.res != nil {
		var tops []int32
		for _, it := range ok {
			if it.Dir {
				if d := s.res.Find(it.Path); d > 0 {
					tops = append(tops, d)
				}
			} else if f := s.res.FindFile(it.Path); f >= 0 && !it.Linked {
				free += s.res.Files[f].Size
			} else if !it.Linked {
				free += it.Size
			}
		}
		free += s.res.Reclaimable(tops)
	}
	id := ""
	if len(ok) > 0 && tooMuch == "" {
		for k, p := range s.pending {
			if time.Since(p.at) > 15*time.Minute {
				delete(s.pending, k)
			}
		}
		id = NewToken()
		s.pending[id] = pending{ok, time.Now()}
	}
	reply(w, map[string]any{"id": id, "items": items, "size": sum, "frees": free, "bin": bin, "problem": tooMuch})
}

// trashConfirm only accepts the id of a review, so exactly what was shown is
// what gets moved.
func (s *Server) trashConfirm(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID string }
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	s.mu.Lock()
	p, ok := s.pending[in.ID]
	delete(s.pending, in.ID)
	g := s.guard
	s.mu.Unlock()
	if !ok || time.Since(p.at) > 15*time.Minute {
		fail(w, http.StatusConflict, "That review has expired. Please review the items again.")
		return
	}
	type outcome struct {
		Path  string `json:"path"`
		Error string `json:"error"`
	}
	out := []outcome{}
	var done []string
	for _, it := range p.items {
		o := outcome{Path: it.Path}
		if err := g.Recycle(it); err != nil {
			o.Error = err.Error()
		}
		if _, err := os.Lstat(it.Path); os.IsNotExist(err) {
			done = append(done, it.Path)
		}
		out = append(out, o)
	}
	if len(done) > 0 {
		s.mu.Lock()
		res := s.res
		if res != nil {
			before := res.Dirs[0].Size
			for _, path := range done {
				res.Remove(path)
			}
			s.recycled += before - res.Dirs[0].Size
			s.review = insight.Review(res, s.Home)
			s.apps = insight.Apps(res, insight.InstalledApps(), s.Home)
		}
		s.mu.Unlock()
	}
	reply(w, out)
}

func (s *Server) securityState(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	reply(w, map[string]any{"checking": s.checking, "error": s.checkErr, "report": s.report})
}

func (s *Server) securityCheck(w http.ResponseWriter, r *http.Request) {
	admin := r.URL.Query().Get("admin") == "1"
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checking {
		s.checking, s.checkErr = true, ""
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			var rep *security.Report
			b, err := s.Shell.Facts(ctx, admin)
			if err == nil {
				rep, err = security.Judge(b, s.Drive, s.Home, time.Now())
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			s.checking = false
			if err != nil {
				s.checkErr = err.Error()
			} else {
				s.report = rep
			}
		}()
	}
	reply(w, true)
}

// securityScan hands one reported file to Defender. Only files named in the
// last report are accepted.
func (s *Server) securityScan(w http.ResponseWriter, r *http.Request) {
	var in struct{ Path string }
	json.NewDecoder(r.Body).Decode(&in)
	s.mu.RLock()
	rep := s.report
	s.mu.RUnlock()
	if rep == nil || in.Path == "" || !rep.Mentions(in.Path) {
		fail(w, http.StatusBadRequest, "That file is not in the last security check.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	found, err := s.Shell.DefenderScan(ctx, in.Path)
	if err != nil {
		fail(w, http.StatusInternalServerError, "Defender could not scan it: "+err.Error())
		return
	}
	reply(w, map[string]any{"found": found, "ignored": rep.Ignored(in.Path), "ignoreKnown": rep.IgnoreKnown})
}

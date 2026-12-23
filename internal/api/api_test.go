package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"storageviewer/internal/scan"
	"storageviewer/internal/trash"
)

type noShell struct{ revealed string }

func (n *noShell) Reveal(p string) error                         { n.revealed = p; return nil }
func (n *noShell) OpenURI(string) error                          { return nil }
func (n *noShell) Elevate(context.Context, *scan.Progress) error { return nil }

func (n *noShell) Facts(context.Context, bool) ([]byte, error) {
	return []byte(`{"startup":[{"kind":"task","name":"Windows Service Task","path":"C:\\Users\\me\\AppData\\Local\\Updates\\WindowsService.exe","hidden":true,"admin":true,"enabled":true}],
		"signatures":[{"path":"C:\\Users\\me\\AppData\\Local\\Updates\\WindowsService.exe","sig":"NotSigned"}],"defender":{"known":true,"realtime":true}}`), nil
}
func (n *noShell) DefenderScan(context.Context, string) (bool, error) { return true, nil }

func setup(t *testing.T) (*Server, http.Handler, string) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	// Not the temporary folder: its path may be a short alias, or be on
	// another drive, and both are refused when recycling.
	dir, err := os.MkdirTemp(home, "storage-viewer-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.MkdirAll(filepath.Join(dir, "vids"), 0o755)
	os.WriteFile(filepath.Join(dir, "vids", "a.mp4"), make([]byte, 3<<20), 0o644)
	os.WriteFile(filepath.Join(dir, "b.zip"), make([]byte, 2<<20), 0o644)
	r, err := scan.Run(context.Background(), dir, &scan.Progress{})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Token: "secret", Host: "127.0.0.1:1", Drive: home[:3], Home: home, File: filepath.Join(t.TempDir(), "s"),
		UI: fstest.MapFS{"index.html": {Data: []byte("ui")}}, Shell: &noShell{}, Quit: func() {}}
	s.res, s.guard, s.pending = r, &trash.Guard{Drive: s.Drive, Home: home}, map[string]pending{}
	return s, s.Handler(), dir
}

func req(h http.Handler, method, url, body string, change func(*http.Request)) (int, string) {
	r := httptest.NewRequest(method, url, strings.NewReader(body))
	r.Host = "127.0.0.1:1"
	r.Header.Set("X-Token", "secret")
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Body)
	return w.Code, string(b)
}

func TestOnlyOurPageGetsIn(t *testing.T) {
	_, h, _ := setup(t)
	for name, c := range map[string]struct {
		change func(*http.Request)
		want   int
	}{
		"ours":         {nil, 200},
		"our origin":   {func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:1") }, 200},
		"no token":     {func(r *http.Request) { r.Header.Del("X-Token") }, 401},
		"bad token":    {func(r *http.Request) { r.Header.Set("X-Token", "x") }, 401},
		"other origin": {func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403},
		"other host":   {func(r *http.Request) { r.Host = "evil.example" }, 403},
	} {
		for _, call := range [][2]string{{"GET", "/api/state"}, {"POST", "/api/cancel"}} {
			if got, _ := req(h, call[0], call[1], "", c.change); got != c.want {
				t.Errorf("%s %s: %d", name, call[1], got)
			}
		}
	}
}

func TestBrowse(t *testing.T) {
	_, h, dir := setup(t)
	if code, b := req(h, "GET", "/api/files?type=video", "", nil); code != 200 || !strings.Contains(b, "a.mp4") || strings.Contains(b, "b.zip") {
		t.Errorf("files: %d %s", code, b)
	}
	if code, b := req(h, "GET", "/api/files?type=video&by=folder", "", nil); code != 200 || !strings.Contains(b, `"name":"vids"`) {
		t.Errorf("by folder: %d %s", code, b)
	}
	if code, _ := req(h, "GET", "/api/dir?path="+filepath.Join(dir, "missing"), "", nil); code != 404 {
		t.Errorf("missing dir: %d", code)
	}
	for _, p := range []string{"overview", "dir", "unreadable"} {
		if code, b := req(h, "GET", "/api/"+p, "", nil); code != 200 {
			t.Errorf("%s: %d %s", p, code, b)
		}
	}
}

func TestTrashNeedsAReview(t *testing.T) {
	s, h, dir := setup(t)
	if b, err := trash.QueryBin(s.Drive); err != nil || b.Fits(5<<20) != "" {
		t.Skip("the Recycle Bin cannot be used here")
	}
	keep := filepath.Join(dir, "b.zip")
	s.pending["old"] = pending{[]trash.Item{{Path: keep}}, time.Now().Add(-time.Hour)}
	for _, id := range []string{"", "nope", "old"} {
		if code, _ := req(h, "POST", "/api/trash/confirm", `{"ID":"`+id+`"}`, nil); code != 409 {
			t.Errorf("id %q: %d", id, code)
		}
	}
	body, _ := json.Marshal(map[string][]string{"Paths": {`C:\Windows`, keep, filepath.Join(dir, "vids"), filepath.Join(dir, "vids", "a.mp4")}})
	code, b := req(h, "POST", "/api/trash/check", string(body), nil)
	var out struct {
		ID    string
		Items []trash.Item
		Frees int64
	}
	json.Unmarshal([]byte(b), &out)
	if code != 200 || len(out.Items) != 3 || out.Items[0].Blocked == "" || out.Frees != 5<<20 {
		t.Fatalf("%d %s", code, b)
	}
	if n := len(s.pending[out.ID].items); n != 2 {
		t.Fatalf("%d items pending", n)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("reviewing removed something")
	}
}

func TestSecurityCheck(t *testing.T) {
	s, h, _ := setup(t)
	scanIt := func(p string) int {
		b, _ := json.Marshal(map[string]string{"Path": p})
		code, _ := req(h, "POST", "/api/security/scan", string(b), nil)
		return code
	}
	const bad = `C:\Users\me\AppData\Local\Updates\WindowsService.exe`
	if scanIt(bad) != 400 {
		t.Error("scanned a file before any check")
	}
	req(h, "POST", "/api/security/check", "", nil)
	for i := 0; i < 100 && s.Busy(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if _, b := req(h, "GET", "/api/security", "", nil); !strings.Contains(b, `"level":"high"`) {
		t.Errorf("report: %s", b)
	}
	if scanIt(bad) != 200 || scanIt(`C:\other.exe`) != 400 {
		t.Error("only reported files may be scanned")
	}
}

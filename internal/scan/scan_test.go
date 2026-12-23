package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 31)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, root string) *Result {
	t.Helper()
	r, err := Run(context.Background(), root, &Progress{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const mb = 1 << 20

func TestNestedSizes(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a", "b", "big.mp4"), 3*mb)
	write(t, filepath.Join(root, "a", "small.txt"), 64<<10)
	write(t, filepath.Join(root, "ünï 日本", "x.bin"), 2*mb)
	r := run(t, root)
	if got := r.Dirs[0].Size; got != 5*mb+64<<10 {
		t.Fatalf("total %d", got)
	}
	a := r.Find(filepath.Join(root, "A")) // case-insensitive
	if a < 0 || r.Dirs[a].Size != 3*mb+64<<10 || r.Dirs[a].SmallCount != 1 || r.Dirs[a].Files != 2 {
		t.Fatalf("a: %d %+v", a, r.Dirs[max(a, 0)])
	}
	f := r.FindFile(filepath.Join(root, "a", "b", "big.mp4"))
	if f < 0 || r.FilePath(f) != filepath.Join(root, "a", "b", "big.mp4") {
		t.Fatal("big.mp4 not found")
	}
	if r.Find(filepath.Join(root, "ünï 日本")) < 0 {
		t.Fatal("unicode folder not found")
	}
	r.Remove(filepath.Join(root, "a", "b"))
	if r.Dirs[0].Size != 2*mb+64<<10 || r.Find(filepath.Join(root, "a", "b")) >= 0 {
		t.Fatal("remove did not update totals")
	}
}

func TestHardLinksCountedOnce(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "store", "f"), 2*mb)
	write(t, filepath.Join(root, "store", "s"), 128<<10)
	deep := filepath.Join(root, "proj", "node_modules")
	os.MkdirAll(deep, 0o755)
	for _, n := range []string{"f", "s"} {
		if err := os.Link(filepath.Join(root, "store", n), filepath.Join(deep, n)); err != nil {
			t.Fatal(err)
		}
	}
	const all = 2*mb + 128<<10
	r := run(t, root)
	store, proj := r.Find(filepath.Join(root, "store")), r.Find(filepath.Join(root, "proj"))
	if r.Dirs[0].Size != all || r.Dirs[store].Size != all || r.Dirs[proj].Size != 0 || r.Dirs[proj].Shared != all {
		t.Fatalf("total %d store %d proj %d shared %d", r.Dirs[0].Size, r.Dirs[store].Size, r.Dirs[proj].Size, r.Dirs[proj].Shared)
	}
	if got := r.Reclaimable([]int32{store}); got != 0 {
		t.Fatalf("store alone frees %d", got)
	}
	if got := r.Reclaimable([]int32{store, proj}); got != all {
		t.Fatalf("both free %d", got)
	}
}

func TestJunctionLoopNotFollowed(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a", "f"), 2*mb)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "a", "loop"), root).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if r := run(t, root); r.Dirs[0].Size != 2*mb || len(r.Dirs) != 2 {
		t.Fatalf("size %d dirs %d", r.Dirs[0].Size, len(r.Dirs))
	}
}

func TestLongPath(t *testing.T) {
	root := t.TempDir()
	p := root
	for range 8 {
		p = filepath.Join(p, strings.Repeat("x", 60))
	}
	write(t, filepath.Join(p, "f"), 2*mb)
	if r := run(t, root); r.Dirs[0].Size != 2*mb || r.Find(p) < 0 {
		t.Fatal("long path missed")
	}
}

func TestUnreadableFolderReported(t *testing.T) {
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	write(t, filepath.Join(locked, "f"), 2*mb)
	write(t, filepath.Join(root, "ok"), 2*mb)
	user := os.Getenv("USERNAME")
	if out, err := exec.Command("icacls", locked, "/deny", user+":(RD)").CombinedOutput(); err != nil {
		t.Skipf("icacls: %s", out)
	}
	defer exec.Command("icacls", locked, "/remove:d", user).Run()
	r := run(t, root)
	if u := r.Unreadable(); len(u) != 1 || u[0] != locked || r.Dirs[0].Size != 2*mb {
		t.Fatalf("unreadable %v size %d", u, r.Dirs[0].Size)
	}
}

func TestSaveLoadAndCancel(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a", "f.mov"), 2*mb)
	r := run(t, root)
	p := filepath.Join(t.TempDir(), "s", "scan.gob.gz")
	if err := r.Save(p); err != nil {
		t.Fatal(err)
	}
	l, err := Load(p)
	if err != nil || l.FindFile(filepath.Join(root, "a", "f.mov")) < 0 || l.Dirs[0].Size != r.Dirs[0].Size {
		t.Fatalf("load: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, root, &Progress{}); err == nil {
		t.Fatal("cancelled scan returned a result")
	}
}

// Set SCAN_REAL=C:\ to time a full scan. It is read-only.
func TestRealDrive(t *testing.T) {
	root := os.Getenv("SCAN_REAL")
	if root == "" {
		t.Skip("SCAN_REAL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	p := &Progress{}
	r, err := Run(ctx, root, p)
	if err != nil {
		t.Fatalf("%v after %d files, %d folders, %d GB", err, p.Files.Load(), p.Dirs.Load(), p.Bytes.Load()>>30)
	}
	const gb = float64(1 << 30)
	t.Logf("took %v files %d dirs %d kept %d links %d", r.Took, p.Files.Load(), len(r.Dirs), len(r.Files), len(r.Links))
	t.Logf("counted %.1f GB, windows says %.1f GB used, shared %.1f, unreadable %d", float64(r.Dirs[0].Size)/gb, float64(r.Total-r.Free)/gb, float64(r.Dirs[0].Shared)/gb, len(r.Unreadable()))
	for g, n := range r.Groups {
		t.Logf("  group %d %.1f", g, float64(n)/gb)
	}
	if out := os.Getenv("SCAN_OUT"); out != "" {
		s := time.Now()
		if err := r.Save(out); err != nil {
			t.Fatal(err)
		}
		st, _ := os.Stat(out)
		t.Logf("saved %d MB in %v", st.Size()>>20, time.Since(s))
	}
}

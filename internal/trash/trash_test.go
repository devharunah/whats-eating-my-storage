package trash

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func guard() *Guard {
	return &Guard{Drive: `C:\`, Home: `C:\Users\me`, Apps: []string{`C:\Users\me\AppData\Local\Programs\Tool`, `C:\wamp64`, `C:\`, `C:\Users`}}
}

func TestProtectedPaths(t *testing.T) {
	g := guard()
	for _, p := range []string{`C:\`, `C:`, `D:\x`, `x`, `\\srv\share\x`, `C:\Windows`, `c:\windows\system32\x.dll`, `C:\Program Files\App`,
		`C:\Program Files (x86)`, `C:\ProgramData\x`, `C:\pagefile.sys`, `C:\Users`, `C:\Users\me`, `C:\Users\other\file`,
		`C:\Users\me\Desktop`, `C:\Users\me\AppData\Local`, `C:\Users\me\ntuser.dat`, `C:\Users\me\.ssh\id`, `C:\Users\me\AppData\Local\Microsoft\Edge`,
		`C:\Users\me\AppData\Local\Programs\Tool\bin`, `C:\wamp64`, `C:\Users\me\vm\ext4.vhdx`, `C:\Users\me\Desktop\..\..\..\Windows`,
		`C:\Users\me\Desktop\a\`, `C:\Users\me\` + strings.Repeat("a", 260), `C:\$Recycle.Bin\x`} {
		if g.Check(p) == "" {
			t.Errorf("%s was allowed", p)
		}
	}
	for _, p := range []string{`C:\Users\me\Desktop\a.mp4`, `C:\r1`, `C:\Users\me\AppData\Local\npm-cache`, `C:\wamp64\www\old`, `C:\WindowsOldStuff`, `C:\Users\me\Downloads\x.iso`} {
		if why := g.Check(p); why != "" {
			t.Errorf("%s was refused: %s", p, why)
		}
	}
}

func TestBinLimits(t *testing.T) {
	const gb = 1 << 30
	for _, c := range []struct {
		b    Bin
		size int64
		ok   bool
	}{{Bin{Max: 10 * gb}, gb, true}, {Bin{Max: 10 * gb}, 11 * gb, false}, {Bin{Max: 10 * gb, Size: 9 * gb}, 2 * gb, false}, {Bin{}, 1, false}, {Bin{Max: 10 * gb, Off: true}, 1, false}} {
		if got := c.b.Fits(c.size) == ""; got != c.ok {
			t.Errorf("%+v size %d: ok=%v", c.b, c.size, got)
		}
	}
}

// live returns a guard for the real profile and a new folder in it.
func live(t *testing.T) (*Guard, string) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "storage-viewer-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return &Guard{Drive: home[:3], Home: home}, dir
}

func TestInspectLinksAndDisks(t *testing.T) {
	g, dir := live(t)
	target := filepath.Join(dir, "target")
	os.MkdirAll(filepath.Join(target, ".git"), 0o755)
	os.WriteFile(filepath.Join(target, "f"), make([]byte, 1000), 0o644)
	link := filepath.Join(dir, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	ctx := context.Background()
	if it := g.Inspect(ctx, target); it.Blocked != "" || it.Size != 1000 || len(it.Warnings) == 0 {
		t.Errorf("target: %+v", it)
	}
	for _, p := range []string{link, filepath.Join(link, "f")} {
		if g.Inspect(ctx, p).Blocked == "" {
			t.Errorf("%s was allowed", p)
		}
	}
	os.WriteFile(filepath.Join(target, "d.vhdx"), nil, 0o644)
	if g.Inspect(ctx, target).Blocked == "" {
		t.Error("folder with a virtual disk was allowed")
	}
}

// Recycles a folder this test creates, checks it can be restored, and takes
// it back out of the bin.
func TestRecycleAndRestore(t *testing.T) {
	g, dir := live(t)
	if b, err := QueryBin(g.Drive); err != nil || b.Fits(1000) != "" {
		t.Skip("the Recycle Bin cannot be used here")
	}
	p := filepath.Join(dir, "sample ünï")
	os.MkdirAll(p, 0o755)
	os.WriteFile(filepath.Join(p, "note.txt"), []byte("hello"), 0o644)
	it := g.Inspect(context.Background(), p)
	if it.Blocked != "" {
		t.Fatal(it.Blocked)
	}

	stale := it
	stale.id++
	if g.Recycle(stale) == nil {
		t.Fatal("recycled an item that changed after review")
	}
	if err := g.Recycle(it); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("still there")
	}

	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	infos, _ := filepath.Glob(g.Drive + `$Recycle.Bin\` + u.User.Sid.String() + `\$I*`)
	for _, i := range infos {
		b, err := os.ReadFile(i)
		if err != nil || len(b) < 30 {
			continue
		}
		var w []uint16
		for k := 28; k+1 < len(b); k += 2 {
			w = append(w, uint16(b[k])|uint16(b[k+1])<<8)
		}
		if strings.TrimRight(string(utf16.Decode(w)), "\x00") != p {
			continue
		}
		data := filepath.Join(filepath.Dir(i), "$R"+filepath.Base(i)[2:])
		if err := os.Rename(data, p); err != nil {
			t.Fatal(err)
		}
		os.Remove(i)
		if got, _ := os.ReadFile(filepath.Join(p, "note.txt")); string(got) != "hello" {
			t.Fatal("restored content differs")
		}
		return
	}
	t.Fatal("not found in the Recycle Bin")
}

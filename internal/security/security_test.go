package security

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type m = map[string]any

func judge(t *testing.T, f m) *Report {
	t.Helper()
	if f["defender"] == nil {
		f["defender"] = m{"known": true, "realtime": true, "updated": now.Unix()}
	}
	b, _ := json.Marshal(f)
	r, err := Judge(b, `C:\`, `C:\Users\me`, now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func levels(r *Report) string {
	var l []string
	for _, f := range r.Findings {
		l = append(l, f.Level)
	}
	return strings.Join(l, " ")
}

// The infection this check was written after.
func TestFindsTheMinerWeSaw(t *testing.T) {
	const exe = `C:\Users\me\AppData\Local\Updates\WindowsService.exe`
	r := judge(t, m{
		"startup":    []m{{"kind": "task", "name": "Windows Service Task", "command": exe, "path": exe, "hidden": true, "admin": true, "enabled": true}},
		"signatures": []m{{"path": exe, "sig": "NotSigned"}},
		"processes":  []m{{"pid": 6804, "name": "cmd", "path": "", "cpu": 521811.0, "started": now.Add(-130 * time.Hour).Unix(), "remotes": []string{"203.0.113.7:85"}}},
		"exclusions": m{"known": true, "paths": []string{`C:\Users\me\AppData\Local\Updates`, `C:\Windows\System32\cmd.exe`, `C:\Users\me\.gradle`}, "processes": []string{"cmd.exe"}},
	})
	if got := levels(r); got != "high high high high info" {
		t.Fatalf("%s %+v", got, r.Findings)
	}
	if !r.Ignored(exe) || r.Ignored(`C:\Users\me\x.exe`) || !r.Mentions(exe) || r.Mentions("") {
		t.Error("ignored or mentioned paths are wrong")
	}
}

func TestWindowsOnAnotherDrive(t *testing.T) {
	b, _ := json.Marshal(m{"defender": m{"known": true, "realtime": true},
		"processes": []m{{"pid": 1, "name": "svchost", "path": `D:\Windows\System32\svchost.exe`}}})
	if r, err := Judge(b, `D:\`, `D:\Users\me`, now); err != nil || len(r.Findings) != 0 {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestOrdinaryLaptopIsQuiet(t *testing.T) {
	old := now.Add(-100 * time.Hour).Unix()
	r := judge(t, m{
		"startup": []m{
			{"name": "OneDrive", "path": `C:\Users\me\AppData\Local\Microsoft\OneDrive\OneDrive.exe`, "enabled": true},
			{"name": "MicrosoftEdgeUpdate", "path": `C:\Users\me\AppData\Local\Microsoft\EdgeUpdate\u.exe`, "enabled": true, "admin": true},
			{"name": "Gone", "path": `C:\old\gone.exe`, "enabled": true},
		},
		"signatures": []m{
			{"path": `C:\Users\me\AppData\Local\Microsoft\OneDrive\OneDrive.exe`, "sig": "Valid"},
			{"path": `C:\Users\me\AppData\Local\Microsoft\EdgeUpdate\u.exe`, "sig": "Valid"},
			{"path": `C:\old\gone.exe`, "sig": "Missing"},
			{"path": `C:\Users\me\proj\biome.exe`, "sig": "NotSigned"},
		},
		"processes": []m{
			{"pid": 1, "name": "svchost", "path": `C:\Windows\System32\svchost.exe`, "cpu": 90000.0, "started": old},
			{"pid": 2, "name": "explorer", "path": `C:\WINDOWS\Explorer.EXE`, "cpu": 9984.0, "started": old},
			{"pid": 3, "name": "cmd", "path": `C:\Windows\System32\cmd.exe`, "cpu": 0.1, "started": old},
			{"pid": 4, "name": "conhost", "path": `C:\Windows\System32\conhost.exe`, "cpu": 4000.0, "started": old},
			{"pid": 5, "name": "biome", "path": `C:\Users\me\proj\biome.exe`, "cpu": 20.0, "started": old, "remotes": []string{"1.2.3.4:443"}},
			{"pid": 6, "name": "chrome", "path": `C:\Program Files\Google\Chrome\chrome.exe`, "cpu": 200000.0, "started": old},
		},
		"exclusions": m{"known": false},
	})
	if len(r.Findings) != 0 {
		t.Fatalf("%+v", r.Findings)
	}
}

func TestSingleSigns(t *testing.T) {
	ps := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	for name, c := range map[string]struct {
		f    m
		want string
	}{
		"fake svchost":    {m{"processes": []m{{"pid": 1, "name": "svchost", "path": `C:\Users\me\svchost.exe`}}}, "high"},
		"encoded command": {m{"startup": []m{{"name": "x", "path": ps, "command": "powershell -w hidden -enc " + strings.Repeat("A", 60), "enabled": true}}, "signatures": []m{{"path": ps, "sig": "Valid"}}}, "high"},
		"changed file":    {m{"startup": []m{{"name": "x", "path": `C:\a\x.exe`, "enabled": true}}, "signatures": []m{{"path": `C:\a\x.exe`, "sig": "HashMismatch"}}}, "high"},
		"plain unsigned":  {m{"startup": []m{{"name": "tool", "path": `C:\tools\t.exe`, "enabled": true}}, "signatures": []m{{"path": `C:\tools\t.exe`, "sig": "NotSigned"}}}, "medium"},
		"old program":     {m{"startup": []m{{"name": "QuickTime Task", "path": `C:\Program Files (x86)\QuickTime\QTTask.exe`, "enabled": true}}, "signatures": []m{{"path": `C:\Program Files (x86)\QuickTime\QTTask.exe`, "sig": "NotSigned"}}}, "info"},
		"turned off":      {m{"startup": []m{{"name": "tool", "path": `C:\tools\t.exe`}}, "signatures": []m{{"path": `C:\tools\t.exe`, "sig": "NotSigned"}}}, "info"},
		"protection off":  {m{"defender": m{"known": true}}, "high"},
		"old definitions": {m{"defender": m{"known": true, "realtime": true, "updated": now.Add(-9 * 24 * time.Hour).Unix()}}, "medium"},
		"whole drive":     {m{"exclusions": m{"known": true, "paths": []string{`C:\`}}}, "high"},
		"home folder":     {m{"exclusions": m{"known": true, "paths": []string{`C:\Users\me`}}}, "high"},
		"exe files":       {m{"exclusions": m{"known": true, "extensions": []string{".exe"}}}, "high"},
	} {
		if got := levels(judge(t, c.f)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if _, err := Judge([]byte("oops"), `C:\`, "", now); err == nil {
		t.Error("bad input accepted")
	}
}

// Set SECURITY_REAL=1 to check this computer. It only reads.
func TestRealComputer(t *testing.T) {
	if os.Getenv("SECURITY_REAL") == "" {
		t.Skip("SECURITY_REAL not set")
	}
	start := time.Now()
	b, err := Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	r, err := Judge(b, home[:3], home, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%v, %d startup, %d processes, ignore list known %v", time.Since(start), r.Startup, r.Processes, r.IgnoreKnown)
	for _, f := range r.Findings {
		t.Logf("%s | %s | %s | %s", f.Level, f.Title, f.Path, strings.Join(f.Reasons, " "))
	}
}

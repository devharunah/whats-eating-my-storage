// Package security looks for common signs of malware. It is not an antivirus:
// it cannot recognise malware by its contents, and it changes nothing.
package security

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type facts struct {
	Startup []struct {
		Kind, Name, Command, Path string
		Hidden, Admin, Enabled    bool
	}
	Processes []struct {
		PID     int
		Name    string
		Path    string
		CPU     float64
		Started int64
		Remotes []string
	}
	Signatures []struct{ Path, Sig, Signer string }
	Threats    []struct {
		Name  string
		When  int64
		Files []string
	}
	Defender struct {
		Known, Realtime bool
		Updated         int64
	}
	Exclusions struct {
		Known                        bool
		Paths, Processes, Extensions []string
	}
}

// Finding is one thing worth the user's attention.
type Finding struct {
	Level   string   `json:"level"` // high, medium or info
	Title   string   `json:"title"`
	Path    string   `json:"path"` // may be empty
	Reasons []string `json:"reasons"`
	Advice  string   `json:"advice"`
}

// Report is the result of a check.
type Report struct {
	When        int64     `json:"when"`
	Findings    []Finding `json:"findings"`
	Startup     int       `json:"startup"`   // items looked at
	Processes   int       `json:"processes"` // programs looked at
	IgnoreKnown bool      `json:"ignoreKnown"`
	ignored     []string
}

// Mentions reports whether path belongs to a finding.
func (r *Report) Mentions(path string) bool {
	for _, f := range r.Findings {
		if f.Path != "" && strings.EqualFold(f.Path, path) {
			return true
		}
	}
	return false
}

// Ignored reports whether Defender is told to skip path.
func (r *Report) Ignored(path string) bool {
	for _, e := range r.ignored {
		if within(path, e) {
			return true
		}
	}
	return false
}

func within(p, base string) bool {
	p, base = strings.ToLower(p), strings.ToLower(strings.TrimSuffix(base, `\`))
	return p == base || strings.HasPrefix(p, base+`\`)
}

var (
	likeWindows = regexp.MustCompile(`(?i)windows|microsoft|svchost|service ?host|system32|defender|win(update|service|sys|logon|host)|csrss|lsass|runtime ?broker`)
	badArgs     = regexp.MustCompile(`(?i)-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{40,}|frombase64string|downloadstring|downloadfile|invoke-webrequest|\biwr\b|https?://|-w(indowstyle)?\s+hidden|javascript:`)
	runners     = set("powershell pwsh cmd wscript cscript mshta rundll32 regsvr32 msbuild installutil regasm")
	// Real copies of these live only in the Windows folder.
	windowsOnly = set("svchost csrss lsass services winlogon smss wininit spoolsv taskhostw dwm conhost runtimebroker sihost explorer ctfmon fontdrvhost dllhost")
	// These normally sit almost idle, so malware that hides inside one stands out.
	quiet = set("cmd notepad conhost dllhost regasm msbuild installutil addinprocess addinprocess32 regsvr32 rundll32 mshta wscript cscript calc")
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

func base(p string) string {
	b := strings.ToLower(filepath.Base(p))
	return strings.TrimSuffix(b, ".exe")
}

// writable reports whether ordinary programs can put files there.
func writable(p string) bool {
	l := strings.ToLower(p)
	return strings.Contains(l, `\appdata\`) || strings.Contains(l, `\temp\`) || strings.Contains(l, `\programdata\`) || strings.Contains(l, `\users\`)
}

// Judge turns collected facts into a report. drive is the one Windows is on,
// such as C:\.
func Judge(raw []byte, drive, home string, now time.Time) (*Report, error) {
	winDir := drive + "Windows"
	var f facts
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("reading the check's results: %w", err)
	}
	r := &Report{When: now.Unix(), Findings: []Finding{}, Startup: len(f.Startup), Processes: len(f.Processes),
		IgnoreKnown: f.Exclusions.Known, ignored: f.Exclusions.Paths}
	type sign struct{ sig, signer string }
	signs := map[string]sign{}
	for _, s := range f.Signatures {
		signs[strings.ToLower(s.Path)] = sign{s.Sig, s.Signer}
	}
	add := func(level, title, path, advice string, reasons ...string) {
		r.Findings = append(r.Findings, Finding{level, title, path, reasons, advice})
	}
	const (
		adviceFile = "If you do not recognise it, scan it with Defender. Do not open it."
		adviceOff  = "Open Windows Security to review this."
	)
	unsigned := func(s sign) (int, string) {
		switch s.sig {
		case "HashMismatch":
			return 4, "The file was changed after its maker signed it."
		case "NotSigned":
			return 2, "It is not signed, so there is no proof of who made it."
		case "NotTrusted":
			return 2, "Windows does not trust its signature."
		}
		return 0, ""
	}

	for _, s := range f.Startup {
		sg := signs[strings.ToLower(s.Path)]
		if sg.sig == "Missing" && !badArgs.MatchString(s.Command) {
			continue // a leftover entry that starts nothing
		}
		score := 0
		var why []string
		note := func(n int, reason string) { score += n; why = append(why, reason) }
		if runners[base(s.Path)] && badArgs.MatchString(s.Command) {
			note(4, "It starts a Windows script tool with a hidden, encoded or internet command: "+clip(s.Command))
		}
		if n, reason := unsigned(sg); n > 0 {
			note(n, reason)
			if likeWindows.MatchString(s.Name+" "+filepath.Base(s.Path)) && !within(s.Path, winDir) {
				note(2, "Its name looks like part of Windows, but it is not.")
			}
			if writable(s.Path) {
				note(1, "It is kept in a folder any program can write to.")
			}
			if s.Hidden {
				note(1, "It is hidden from the normal list of scheduled tasks.")
			}
			if s.Admin {
				note(1, "It runs with administrator rights.")
			}
		}
		if score < 2 {
			continue
		}
		level := "medium"
		if score >= 5 || score >= 4 && len(why) == 1 {
			level = "high"
		}
		if len(why) == 1 && score == 2 && (within(s.Path, drive+"Program Files") || within(s.Path, drive+"Program Files (x86)")) {
			level = "info" // old but properly installed programs are often unsigned
		}
		if !s.Enabled {
			level = "info"
			why = append(why, "It is turned off, so it does not start.")
		}
		add(level, s.Name+" starts with Windows", s.Path, adviceFile, why...)
	}

	seen := map[string]bool{}
	for _, p := range f.Processes {
		name := strings.ToLower(p.Name)
		sg := signs[strings.ToLower(p.Path)]
		hours := p.CPU / 3600
		age := now.Sub(time.Unix(p.Started, 0)).Hours()
		busy := hours >= 1 && (p.Started == 0 || hours/max(age, 1) >= 0.25)
		online := ""
		if len(p.Remotes) > 0 {
			online = "It is connected to " + strings.Join(p.Remotes[:min(len(p.Remotes), 3)], ", ") + "."
		}
		var level string
		var why []string
		switch {
		case windowsOnly[name] && p.Path != "" && !within(p.Path, winDir):
			level, why = "high", []string{"It uses the name of a Windows program, but is not in the Windows folder."}
		case quiet[name] && busy:
			level = "high"
			why = []string{fmt.Sprintf("It has used %.0f hours of processor time. This program normally uses almost none, so something may be hiding inside it.", hours)}
		default:
			n, reason := unsigned(sg)
			if n == 0 || !writable(p.Path) || !busy && n < 4 && !(likeWindows.MatchString(filepath.Base(p.Path))) {
				continue // unsigned tools are common, so that alone is not reported
			}
			level, why = "medium", []string{reason, "It is kept in a folder any program can write to."}
			if busy {
				why = append(why, fmt.Sprintf("It has used %.0f hours of processor time.", hours))
			}
			if likeWindows.MatchString(filepath.Base(p.Path)) {
				level = "high"
				why = append(why, "Its name looks like part of Windows, but it is not.")
			}
		}
		key := name + "|" + strings.ToLower(p.Path)
		if quiet[name] {
			key += fmt.Sprint(p.PID)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if online != "" {
			why = append(why, online)
		}
		advice := adviceFile
		if quiet[name] && within(p.Path, winDir) || p.Path == "" {
			advice = "The program itself is probably genuine, so scanning it will not help. Run a Microsoft Defender Offline scan."
		}
		add(level, fmt.Sprintf("%s is running (process %d)", p.Name, p.PID), p.Path, advice, why...)
	}

	if !f.Defender.Known {
		add("info", "Defender's state could not be read", "", adviceOff, "Another antivirus may be in charge.")
	} else if !f.Defender.Realtime {
		add("high", "Defender's real-time protection is off", "", adviceOff, "New files are not being checked. This is normal only if you use another antivirus.")
	} else if f.Defender.Updated > 0 && now.Sub(time.Unix(f.Defender.Updated, 0)) > 7*24*time.Hour {
		add("medium", "Defender is out of date", "", adviceOff, "Its list of known malware is over a week old.")
	}

	adviceIgnore := "In Windows Security, open Virus & threat protection > Manage settings > Exclusions and remove it."
	for _, p := range f.Exclusions.Processes {
		if b := base(p); runners[b] || windowsOnly[b] {
			add("high", "Defender ignores whatever "+filepath.Base(p)+" opens", "", adviceIgnore, "Malware adds this so its files are not checked. There is rarely a good reason for it.")
		} else {
			add("info", "Defender ignores whatever "+filepath.Base(p)+" opens", "", adviceIgnore, "Fine if you or a developer tool added it.")
		}
	}
	var plain []string
	for _, p := range f.Exclusions.Paths {
		switch {
		case len(p) <= 3 || within(home, p) || within(p, winDir) || strings.EqualFold(p, filepath.Join(home, "AppData")) ||
			strings.EqualFold(p, filepath.Join(home, `AppData\Local`)) || strings.EqualFold(p, filepath.Join(home, `AppData\Roaming`)) || strings.HasSuffix(strings.ToLower(p), `\temp`):
			add("high", "Defender ignores "+p, "", adviceIgnore, "Malware often adds places like this so it is not found.")
		default:
			plain = append(plain, p)
		}
	}
	if len(plain) > 0 {
		title := "Defender ignores 1 other place"
		if len(plain) > 1 {
			title = fmt.Sprintf("Defender ignores %d other places", len(plain))
		}
		add("info", title, "",
			"Remove any you do not recognise, under Exclusions in Windows Security.", append([]string{"Developer tools often add their own folders. Nothing in these is checked:"}, plain...)...)
	}
	for _, e := range f.Exclusions.Extensions {
		level := "medium"
		if set("exe dll ps1 bat cmd vbs js scr")[strings.ToLower(strings.TrimPrefix(e, "."))] {
			level = "high"
		}
		add(level, "Defender ignores all "+e+" files", "", adviceIgnore, "Malware of this type would not be found.")
	}
	for _, t := range f.Threats {
		name := t.Name
		if name == "" {
			name = "a threat"
		}
		var files []string
		for _, x := range t.Files {
			files = append(files, strings.TrimPrefix(strings.TrimPrefix(x, "file:"), "_"))
		}
		add("info", "Defender found "+name+" on "+time.Unix(t.When, 0).Format("2 Jan 2006"), "",
			"Check in Windows Security > Protection history that it was removed.", files...)
	}

	rank := map[string]int{"high": 0, "medium": 1, "info": 2}
	sort.SliceStable(r.Findings, func(a, b int) bool { return rank[r.Findings[a].Level] < rank[r.Findings[b].Level] })
	return r, nil
}

func clip(s string) string {
	if r := []rune(s); len(r) > 160 {
		return string(r[:160]) + "…"
	}
	return s
}

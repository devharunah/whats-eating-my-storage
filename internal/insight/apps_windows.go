// Package insight turns a finished scan into apps and review suggestions.
package insight

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/sys/windows/registry"

	"storageviewer/internal/scan"
)

// Installed is an entry from Windows' own list of installed programs.
type Installed struct {
	Name      string
	Publisher string
	Location  string // may be empty
	Reported  int64  // size claimed by the installer; may be 0
}

// InstalledApps reads the registry. Microsoft Store apps are not listed there.
func InstalledApps() []Installed {
	const key = `Software\Microsoft\Windows\CurrentVersion\Uninstall`
	seen := map[string]bool{}
	var out []Installed
	for _, h := range []struct {
		k    registry.Key
		view uint32
	}{{registry.LOCAL_MACHINE, registry.WOW64_64KEY}, {registry.LOCAL_MACHINE, registry.WOW64_32KEY}, {registry.CURRENT_USER, 0}} {
		k, err := registry.OpenKey(h.k, key, registry.ENUMERATE_SUB_KEYS|h.view)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			s, err := registry.OpenKey(h.k, key+`\`+n, registry.QUERY_VALUE|h.view)
			if err != nil {
				continue
			}
			name, _, _ := s.GetStringValue("DisplayName")
			pub, _, _ := s.GetStringValue("Publisher")
			loc, _, _ := s.GetStringValue("InstallLocation")
			kb, _, _ := s.GetIntegerValue("EstimatedSize")
			hidden, _, _ := s.GetIntegerValue("SystemComponent")
			s.Close()
			name = strings.TrimSpace(name)
			if name == "" || hidden == 1 || seen[strings.ToLower(name)] {
				continue
			}
			seen[strings.ToLower(name)] = true
			loc = strings.Trim(strings.TrimSpace(loc), `"`)
			if loc != "" {
				loc = filepath.Clean(loc)
			}
			if !filepath.IsAbs(loc) || len(loc) <= 3 {
				loc = ""
			}
			out = append(out, Installed{name, pub, loc, int64(kb) << 10})
		}
	}
	return out
}

// Place is a folder that belongs, or probably belongs, to an app.
type Place struct {
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	Guess bool   `json:"guess"` // matched by name only
}

// App is one row of the Apps screen.
type App struct {
	Name      string  `json:"name"`
	Publisher string  `json:"publisher"`
	Installed bool    `json:"installed"` // false: only a data folder was found
	Size      int64   `json:"size"`
	Reported  bool    `json:"reported"` // size is the installer's claim, not measured
	Places    []Place `json:"places"`
}

var noise = regexp.MustCompile(`\(.*?\)|\b(version|user|x64|x86|64-bit|32-bit|amd64|edition)\b|\bv?\d+(\.\d+)*\b`)
var nonWord = regexp.MustCompile(`[^\p{L}\p{N}]+`)

func norm(s string) string {
	return nonWord.ReplaceAllString(noise.ReplaceAllString(strings.ToLower(s), " "), "")
}

// Apps matches installed programs with folders in the scan. Folders under
// AppData that match no program are listed on their own if large.
func Apps(r *scan.Result, installed []Installed, home string) []App {
	apps := make([]App, 0, len(installed))
	byName := map[string]int{}
	used := map[int32]bool{}
	add := func(a *App, d int32, guess bool) {
		// Skip folders inside, or around, one already counted.
		for u := range used {
			if r.Under(d, u) || r.Under(u, d) {
				return
			}
		}
		used[d] = true
		a.Places = append(a.Places, Place{r.Path(d), r.Dirs[d].Size, guess})
		a.Size += r.Dirs[d].Size
	}
	for _, in := range installed {
		a := App{Name: in.Name, Publisher: in.Publisher, Installed: true, Places: []Place{}}
		if in.Location != "" && !strings.EqualFold(in.Location, home) {
			if d := r.Find(in.Location); d > 0 && r.Depth(d) >= 1 {
				add(&a, d, false)
			}
		}
		apps = append(apps, a)
		if n := norm(in.Name); len(n) >= 3 {
			if _, dup := byName[n]; !dup {
				byName[n] = len(apps) - 1
			}
		}
	}

	type loose struct {
		d    int32
		name string
	}
	var rest []loose
	visit := func(parent string, hideDot bool) {
		p := r.Find(parent)
		if p < 0 {
			return
		}
		for _, k := range r.Children(p) {
			d := &r.Dirs[k]
			if d.Gone || hideDot && !strings.HasPrefix(d.Name, ".") {
				continue
			}
			if i, ok := byName[norm(d.Name)]; ok {
				add(&apps[i], k, true)
				continue
			}
			// Publisher\App, such as Google\Chrome.
			for _, kk := range r.Children(k) {
				if r.Dirs[kk].Gone {
					continue
				}
				for _, n := range []string{norm(r.Dirs[kk].Name), norm(d.Name + " " + r.Dirs[kk].Name)} {
					if i, ok := byName[n]; ok {
						add(&apps[i], kk, true)
						break
					}
				}
			}
			rest = append(rest, loose{k, d.Name})
		}
	}
	local := filepath.Join(home, `AppData\Local`)
	for _, p := range []string{local, filepath.Join(home, `AppData\Roaming`), filepath.Join(home, `AppData\LocalLow`),
		filepath.Join(local, "Programs"), os.Getenv("ProgramData"), os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		if p != "" {
			visit(p, false)
		}
	}
	visit(home, true)

	skip := map[string]bool{"packages": true, "programs": true, "temp": true, "microsoft": true, "common files": true, "package cache": true}
	extra := map[string]int{}
	for _, l := range rest {
		size := r.Dirs[l.d].Size
		for u := range used {
			if u != l.d && r.Under(u, l.d) {
				size -= r.Dirs[u].Size
			}
		}
		if size < 200<<20 || skip[strings.ToLower(l.name)] || used[l.d] {
			continue
		}
		key := norm(l.name)
		i, ok := extra[key]
		if !ok {
			i = len(apps)
			extra[key] = i
			apps = append(apps, App{Name: l.name, Places: []Place{}})
		}
		apps[i].Places = append(apps[i].Places, Place{r.Path(l.d), size, true})
		apps[i].Size += size
	}

	for i := range apps {
		if len(apps[i].Places) == 0 && i < len(installed) {
			apps[i].Size, apps[i].Reported = installed[i].Reported, true
		}
		p := apps[i].Places
		sort.Slice(p, func(a, b int) bool { return p[a].Size > p[b].Size })
	}
	sort.SliceStable(apps, func(a, b int) bool { return apps[a].Size > apps[b].Size })
	return apps
}

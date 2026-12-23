package insight

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"storageviewer/internal/classify"
	"storageviewer/internal/scan"
)

// Item is one path inside a suggestion.
type Item struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Shared int64  `json:"shared"`
	Mod    int64  `json:"mod"`
}

// Suggestion is a group of paths worth a look. It never means "safe to delete".
type Suggestion struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	What    string `json:"what"`
	Effect  string `json:"effect"`
	Command string `json:"command"` // better way to do it, if there is one
	Recycle bool   `json:"recycle"` // false: use the command or app instead
	Size    int64  `json:"size"`
	Items   []Item `json:"items"`
}

type known struct {
	id, title, what, effect, command string
	recycle                          bool
	paths                            []string // relative to the profile
}

var knowns = []known{
	{"npm", "npm download cache", "Copies of packages npm has downloaded before.", "npm downloads them again when needed. Your projects keep working.", "npm cache clean --force", true, []string{`AppData\Local\npm-cache`}},
	{"pnpm", "pnpm package store", "One shared copy of every package pnpm has installed. Projects link to it.", "The command removes only packages no project uses any more. Deleting the folder itself may free much less than its size, because projects still hold the same files.", "pnpm store prune", false, []string{`AppData\Local\pnpm\store`}},
	{"gradle", "Gradle cache", "Downloaded Android and Java build files.", "The next build downloads them again and will be slow.", "", true, []string{`.gradle\caches`, `.gradle\wrapper\dists`}},
	{"playwright", "Playwright browsers", "Browsers downloaded for automated testing.", "Tests need 'npx playwright install' before they run again.", "", true, []string{`AppData\Local\ms-playwright`}},
	{"pipcache", "Python download caches", "Packages pip and uv have downloaded before.", "They are downloaded again when needed.", "pip cache purge", true, []string{`AppData\Local\pip\cache`, `AppData\Local\uv\cache`}},
	{"cache", "General tool cache", "Files that various tools keep to start faster, sometimes including AI models.", "Tools rebuild or download them again. Look inside first.", "", true, []string{`.cache`}},
	{"capcut", "CapCut cache", "Previews and temporary renders from CapCut.", "CapCut rebuilds previews. Close it first, and keep the cache if you have unfinished projects.", "", true, []string{`AppData\Local\CapCut\User Data\Cache`}},
	{"dumps", "Crash reports", "Files saved when an app crashed.", "Only useful for investigating those crashes.", "", true, []string{`AppData\Local\CrashDumps`}},
	{"temp", "Temporary files", "Leftovers from apps and installers. Running apps may still use some.", "Windows can clear these safely, skipping files in use.", "Settings > System > Storage > Temporary files", false, []string{`AppData\Local\Temp`}},
	{"avd", "Android emulators", "Virtual phones, including their apps and data.", "Everything inside that virtual phone is lost.", "Android Studio > Device Manager > Delete", false, []string{`.android\avd`}},
	{"ollama", "Ollama AI models", "AI models downloaded to run on this laptop.", "A removed model must be downloaded again.", "ollama rm <model name>", false, []string{`.ollama\models`}},
}

var version = regexp.MustCompile(`^v?\d+(\.\d+){1,3}$`)

// Review finds suggestions. Largest first.
func Review(r *scan.Result, home string) []Suggestion {
	out := []Suggestion{}
	push := func(s Suggestion) {
		for _, i := range s.Items {
			s.Size += i.Size
		}
		if len(s.Items) == 0 || s.Size < 50<<20 {
			return
		}
		sort.Slice(s.Items, func(a, b int) bool { return s.Items[a].Size > s.Items[b].Size })
		if len(s.Items) > 200 {
			s.Items = s.Items[:200]
		}
		out = append(out, s)
	}
	dirItem := func(d int32) Item {
		x := &r.Dirs[d]
		return Item{r.Path(d), x.Size, x.Shared, x.Mod}
	}
	fileItem := func(f int32) Item {
		x := &r.Files[f]
		return Item{r.FilePath(f), x.Size, 0, x.Mod}
	}

	for _, k := range knowns {
		s := Suggestion{ID: k.id, Title: k.title, What: k.what, Effect: k.effect, Command: k.command, Recycle: k.recycle}
		for _, p := range k.paths {
			if d := r.Find(filepath.Join(home, p)); d >= 0 {
				s.Items = append(s.Items, dirItem(d))
			}
		}
		push(s)
	}

	modules := Suggestion{ID: "node_modules", Title: "Project packages (node_modules)", Recycle: true,
		What:   "Packages installed inside each JavaScript project. The date helps spot projects you no longer work on.",
		Effect: "Run the project's install command again before using it."}
	venvs := Suggestion{ID: "venv", Title: "Python environments", Recycle: true,
		What:   "Python packages installed for one project.",
		Effect: "Recreate the environment before using the project. Check that it has a requirements file."}
	versions := Suggestion{ID: "versions", Title: "Folders holding several app versions", Recycle: false,
		What:   "Some apps keep old versions of themselves after updating.",
		Effect: "Usually only the newest is needed, but that depends on the app. Open the folder to compare, and prefer reinstalling the app."}
	depth := make([]bool, len(r.Dirs)) // inside a node_modules or environment
	for i := int32(1); int(i) < len(r.Dirs); i++ {
		d := &r.Dirs[i]
		if d.Gone || r.Dirs[d.Parent].Gone {
			d.Gone = true
			continue
		}
		if depth[d.Parent] || d.Zone == classify.System || d.Zone == classify.Bin {
			depth[i] = true
			continue
		}
		name := strings.ToLower(d.Name)
		switch {
		case name == "node_modules" && r.Dirs[d.Parent].Zone == classify.Other:
			depth[i] = true
			if d.Size+d.Shared >= 20<<20 {
				modules.Items = append(modules.Items, dirItem(i))
			}
		case (name == ".venv" || name == "venv") && r.Dirs[d.Parent].Zone == classify.Other:
			depth[i] = true
			if d.Size >= 20<<20 {
				venvs.Items = append(venvs.Items, dirItem(i))
			}
		case d.Zone == classify.Apps && d.Size >= 500<<20:
			n := 0
			for _, k := range r.Children(i) {
				if version.MatchString(r.Dirs[k].Name) && r.Dirs[k].Size > 50<<20 {
					n++
				}
			}
			if n >= 2 {
				versions.Items = append(versions.Items, dirItem(i))
			}
		}
	}
	push(modules)
	push(venvs)
	push(versions)

	installers := Suggestion{ID: "installers", Title: "Installers and archives in Downloads", Recycle: true,
		What:   "Setup files, disc images and compressed files you downloaded.",
		Effect: "Usually not needed once installed or unpacked. Keep any you cannot download again."}
	disks := Suggestion{ID: "vdisks", Title: "Virtual disks", Recycle: false,
		What:    "Each file is the whole disk of a Linux system, container tool or virtual machine.",
		Effect:  "Everything inside is lost. Remove it from the app that made it, never by deleting the file.",
		Command: "podman system prune, or wsl --unregister <name>"}
	dl := r.Find(filepath.Join(home, "Downloads"))
	avd := r.Find(filepath.Join(home, `.android\avd`))
	for i := range r.Files {
		f := &r.Files[i]
		if f.Gone || f.Shared || f.Size < 50<<20 || r.IsGone(f.Dir) {
			continue
		}
		switch {
		case f.Type == classify.VDisk:
			if z := r.Dirs[f.Dir].Zone; z != classify.System && z != classify.Bin && !(avd >= 0 && r.Under(f.Dir, avd)) {
				disks.Items = append(disks.Items, fileItem(int32(i)))
			}
		case (f.Type == classify.Installer || f.Type == classify.Archive) && dl >= 0 && r.Under(f.Dir, dl):
			installers.Items = append(installers.Items, fileItem(int32(i)))
		}
	}
	push(installers)
	push(disks)

	for _, s := range []struct{ file, title, what, effect, cmd string }{
		{"hiberfil.sys", "Hibernation file", "Space reserved so Windows can hibernate and start faster.", "Turning it off removes hibernate and Fast Startup. Run the command as administrator.", "powercfg /h off"},
		{"pagefile.sys", "Page file", "Overflow memory that Windows manages itself.", "Best left alone. It shrinks and grows with memory use, and a restart can reduce it.", ""},
	} {
		if f := r.FindFile(r.Dirs[0].Name + s.file); f >= 0 {
			push(Suggestion{ID: s.file, Title: s.title, What: s.what, Effect: s.effect, Command: s.cmd, Items: []Item{fileItem(f)}})
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Size > out[b].Size })
	return out
}

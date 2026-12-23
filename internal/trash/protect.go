// Package trash moves items to the Recycle Bin, and refuses anything that
// would break Windows, an installed app, or bypass the bin.
package trash

import (
	"path/filepath"
	"strings"
)

// Guard knows which paths must not be recycled.
type Guard struct {
	Drive string   // C:\
	Home  string   // C:\Users\name
	Apps  []string // install folders of programs Windows knows about
	Own   []string // this tool's own files
}

// within reports whether p is base or inside it.
func within(p, base string) bool {
	p, base = strings.ToLower(p), strings.ToLower(strings.TrimSuffix(base, `\`))
	return p == base || strings.HasPrefix(p, base+`\`)
}

const (
	why0System  = "Windows needs this. Removing it could stop the laptop from starting."
	why0Program = "This belongs to installed programs. Uninstall the program instead."
)

var systemNames = []string{"Windows", "Recovery", "System Volume Information", "$Recycle.Bin", "Boot", "EFI", "Config.Msi",
	"PerfLogs", "Documents and Settings", "$WinREAgent", "$WINDOWS.~BT", "$Windows.~WS", "Windows.old"}

var profileFolders = []string{"", "AppData", `AppData\Local`, `AppData\Roaming`, `AppData\LocalLow`, `AppData\Local\Programs`,
	"Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "OneDrive", `OneDrive\Desktop`, `OneDrive\Documents`,
	`OneDrive\Pictures`, "Contacts", "Favorites", "Links", "Saved Games", "Searches", "3D Objects"}

// Check returns why p must not be recycled, or "" if it may be. p must be a
// full path with links already resolved.
func (g *Guard) Check(p string) string {
	if len(p) < 4 || p[1] != ':' || filepath.Clean(p) != p || !within(p, g.Drive) {
		return "Only files and folders on " + g.Drive + " can be recycled here."
	}
	if len(p) >= 260 {
		return "This path is too long for the Recycle Bin."
	}
	// Protected areas: refused inside, outside and exactly.
	area := func(base, why string) string {
		if within(p, base) || within(base, p) {
			return why
		}
		return ""
	}
	for _, n := range systemNames {
		if w := area(g.Drive+n, why0System); w != "" {
			return w
		}
	}
	for _, n := range []string{"Program Files", "Program Files (x86)", "ProgramData"} {
		if w := area(g.Drive+n, why0Program); w != "" {
			return w
		}
	}
	if within(p, g.Drive+"Users") && !within(p, g.Home) || within(g.Home, p) {
		return "This is a user profile, or belongs to another user."
	}
	for _, f := range profileFolders {
		if strings.EqualFold(p, filepath.Join(g.Home, f)) {
			return "Windows expects this folder to exist. Pick items inside it instead."
		}
	}
	for _, f := range []string{`AppData\Local\Microsoft`, `AppData\Roaming\Microsoft`, `AppData\Local\Packages`} {
		if w := area(filepath.Join(g.Home, f), "Windows and Store apps keep settings here. Use Windows' own settings instead."); w != "" {
			return w
		}
	}
	for _, f := range []string{".ssh", ".gnupg"} {
		if w := area(filepath.Join(g.Home, f), "This holds your sign-in keys."); w != "" {
			return w
		}
	}
	base := strings.ToLower(filepath.Base(p))
	if strings.EqualFold(filepath.Dir(p), g.Home) && strings.HasPrefix(base, "ntuser") {
		return why0System
	}
	if strings.EqualFold(filepath.Dir(p), strings.TrimSuffix(g.Drive, `\`)+`\`) && strings.HasSuffix(base, ".sys") {
		return why0System
	}
	for _, a := range g.Apps {
		a = strings.TrimSuffix(a, `\`)
		if a == "" || within(g.Home, a) {
			continue // a bogus install location must not block everything
		}
		atRoot := strings.Count(a, `\`) == 1 // C:\wamp64 also holds the user's sites
		if within(a, p) || within(p, a) && !atRoot {
			return why0Program
		}
	}
	for _, o := range g.Own {
		if w := area(o, "This is part of the storage viewer itself."); w != "" {
			return w
		}
	}
	if IsDisk(base) {
		return whyDisk
	}
	return ""
}

const whyDisk = "This holds a virtual disk. Remove it from the app that made it, such as Podman, WSL or Android Studio."

// IsDisk reports whether name is a virtual disk file.
func IsDisk(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".vhd", ".vhdx", ".avhdx", ".vmdk", ".vdi", ".qcow2":
		return true
	}
	return false
}

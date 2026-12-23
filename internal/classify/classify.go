// Package classify turns paths and file names into plain-language groups.
package classify

import (
	"path/filepath"
	"strings"
)

// Group is both a kind of file and a slice of the overview.
type Group uint8

const (
	Other Group = iota
	Video
	Image
	Audio
	Document
	Archive
	Installer
	VDisk
	Dev
	Apps
	System
	Bin
	NumGroups
)

// Names are the identifiers used by the API.
var Names = [NumGroups]string{"other", "video", "image", "audio", "document", "archive", "installer", "vdisk", "dev", "apps", "system", "bin"}

// Parse is the inverse of Names.
func Parse(s string) (Group, bool) {
	for i, n := range Names {
		if n == s {
			return Group(i), true
		}
	}
	return 0, false
}

var exts = map[string]Group{}

func init() {
	for g, list := range map[Group]string{
		Video:     "mp4 mov mkv avi wmv webm m4v flv mpg mpeg 3gp mts m2ts yuv",
		Image:     "jpg jpeg png gif bmp tif tiff webp heic heif raw cr2 cr3 nef arw dng psd psb ai svg",
		Audio:     "mp3 wav flac aac m4a ogg opus wma aiff",
		Document:  "pdf doc docx xls xlsx ppt pptx txt md csv epub odt rtf",
		Archive:   "zip rar 7z tar gz tgz xz bz2 zst cab",
		Installer: "exe msi msix appx iso apk aab dmg msixbundle appxbundle",
		VDisk:     "vhd vhdx avhdx vmdk vdi qcow2",
	} {
		for _, e := range strings.Fields(list) {
			exts["."+e] = g
		}
	}
}

// FileType looks only at the file name.
func FileType(name string) Group { return exts[strings.ToLower(filepath.Ext(name))] }

// FileGroup is the overview group: where a file lives wins over its extension,
// so a video shipped inside an app counts as the app.
func FileGroup(zone Group, name string) Group {
	t := FileType(name)
	if t == VDisk && zone != System && zone != Bin {
		return VDisk
	}
	if zone != Other {
		return zone
	}
	return t
}

// Folder names that hold tooling or rebuildable developer files anywhere.
var devNames = set("node_modules .gradle .m2 .nuget .cargo .rustup .venv venv __pycache__ .android .cache " +
	"npm-cache pnpm ms-playwright .expo .swc-cache .vscode .cursor .jdks .konan .pub-cache .bun .ollama")

var devAppData = set(`local\android local\yarn local\pip local\nuget local\go-build local\deno local\uv ` +
	`local\pypoetry local\electron local\node-gyp local\jetbrains local\docker local\wsl roaming\npm roaming\code roaming\cursor`)

var systemRoots = set("windows recovery $winreagent $windows.~bt $windows.~ws windows.old config.msi perflogs esd boot efi") // plus the two below, whose names contain spaces

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// RootZone is the zone of the folder a scan starts from. Loose files in a
// drive root are the page file, hibernation file and similar.
func RootZone(root string) Group {
	if len(root) == 3 {
		return System
	}
	return Other
}

// Zone returns the group a folder belongs to, given its parent's zone.
func Zone(parent Group, path string) Group {
	parts := strings.Split(strings.ToLower(path), `\`)
	name := parts[len(parts)-1]
	if len(parts) == 2 && len(parts[0]) == 2 { // directly in a drive root
		switch {
		case name == "$recycle.bin":
			return Bin
		case systemRoots[name] || name == "system volume information" || name == "documents and settings":
			return System
		case name == "program files" || name == "program files (x86)" || name == "programdata":
			return Apps
		case devNames[name]:
			return Dev
		}
		return Other
	}
	if parent == System || parent == Bin || parent == Dev {
		return parent
	}
	if devNames[name] {
		return Dev
	}
	if parent == Apps {
		if n := len(parts); n >= 3 && parts[n-3] == "appdata" && devAppData[parts[n-2]+`\`+name] {
			return Dev
		}
		return Apps
	}
	if name == "appdata" && len(parts) == 4 && parts[1] == "users" {
		return Apps
	}
	return Other
}

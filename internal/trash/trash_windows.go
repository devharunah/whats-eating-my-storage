package trash

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Bin describes the Recycle Bin of one drive.
type Bin struct {
	Size  int64 `json:"size"`
	Items int64 `json:"items"`
	Max   int64 `json:"max"` // 0 if unknown
	Off   bool  `json:"off"` // Windows is set to delete without the bin
}

var (
	shell32       = windows.NewLazySystemDLL("shell32.dll")
	ole32         = windows.NewLazySystemDLL("ole32.dll")
	queryBin      = shell32.NewProc("SHQueryRecycleBinW")
	itemFromPath  = shell32.NewProc("SHCreateItemFromParsingName")
	coCreate      = ole32.NewProc("CoCreateInstance")
	clsidFileOp   = windows.GUID{Data1: 0x3ad05575, Data2: 0x8857, Data3: 0x4850, Data4: [8]byte{0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09}}
	iidFileOp     = windows.GUID{Data1: 0x947aab5f, Data2: 0x0a5c, Data3: 0x4c13, Data4: [8]byte{0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8}}
	iidShellItem  = windows.GUID{Data1: 0x43826d1e, Data2: 0xe718, Data3: 0x42ee, Data4: [8]byte{0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe}}
	errNotInBin   = errors.New("the item is gone, but the Recycle Bin did not grow; please check the bin")
	errStillThere = errors.New("Windows did not move it, probably because a program is using it")
)

// QueryBin reads the state of the bin on drive (C:\).
func QueryBin(drive string) (Bin, error) {
	var info struct {
		cb    uint32
		_     uint32
		size  int64
		items int64
	}
	info.cb = uint32(unsafe.Sizeof(info))
	p, err := windows.UTF16PtrFromString(drive)
	if err != nil {
		return Bin{}, err
	}
	if hr, _, _ := queryBin.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&info))); int32(hr) < 0 {
		return Bin{}, fmt.Errorf("reading the Recycle Bin: 0x%x", uint32(hr))
	}
	b := Bin{Size: info.size, Items: info.items}
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		if k, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`, registry.QUERY_VALUE); err == nil {
			if v, _, err := k.GetIntegerValue("NoRecycleFiles"); err == nil && v == 1 {
				b.Off = true
			}
			k.Close()
		}
	}
	vol := make([]uint16, 64)
	if windows.GetVolumeNameForVolumeMountPoint(p, &vol[0], uint32(len(vol))) == nil {
		name := windows.UTF16ToString(vol) // \\?\Volume{guid}\
		if i, j := strings.Index(name, "{"), strings.Index(name, "}"); i >= 0 && j > i {
			k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\`+name[i:j+1], registry.QUERY_VALUE)
			if err == nil {
				if v, _, err := k.GetIntegerValue("MaxCapacity"); err == nil {
					b.Max = int64(v) << 20
				}
				if v, _, err := k.GetIntegerValue("NukeOnDelete"); err == nil && v == 1 {
					b.Off = true
				}
				k.Close()
			}
		}
	}
	return b, nil
}

// identity resolves links in p and returns the real path and a stable file ID.
func identity(p string) (real string, id uint64, links uint32, err error) {
	u, err := windows.UTF16PtrFromString(`\\?\` + p)
	if err != nil {
		return "", 0, 0, err
	}
	h, err := windows.CreateFile(u, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", 0, 0, err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", 0, 0, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return "", 0, 0, err
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow), fi.NumberOfLinks, nil
}

// Item is the checked state of one selected path.
type Item struct {
	Path     string   `json:"path"`
	Dir      bool     `json:"dir"`
	Blocked  string   `json:"blocked"` // reason, or empty
	Warnings []string `json:"warnings"`
	Size     int64    `json:"size"` // file sizes added up, which is what the bin counts
	Files    int64    `json:"files"`
	Linked   bool     `json:"linked"` // a single file whose data also has another path
	id       uint64
}

func isLink(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0
}

// Inspect checks one path against the live file system.
func (g *Guard) Inspect(ctx context.Context, p string) Item {
	it := Item{Path: p, Warnings: []string{}}
	if it.Blocked = g.Check(p); it.Blocked != "" {
		return it
	}
	real, id, links, err := identity(p)
	if err != nil {
		it.Blocked = "It could not be opened. It may already be gone, or in use."
		return it
	}
	if !strings.EqualFold(real, p) || isLink(p) {
		it.Blocked = "This is a link to another place, so it was left alone."
		return it
	}
	it.id = id
	fi, err := os.Lstat(p)
	if err != nil {
		it.Blocked = "It could not be read."
		return it
	}
	it.Dir = fi.IsDir()
	git, denied := false, false
	if !it.Dir {
		it.Size, it.Files, it.Linked = fi.Size(), 1, links > 1
	} else {
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				denied = true
				return nil
			}
			if d.IsDir() {
				if d.Name() == ".git" && !strings.Contains(strings.ToLower(path), `\node_modules\`) {
					git = true
				}
				return nil
			}
			if IsDisk(d.Name()) {
				it.Blocked = whyDisk
				return filepath.SkipAll
			}
			if i, err := d.Info(); err == nil {
				it.Size += i.Size()
				it.Files++
			}
			return nil
		})
		if err != nil {
			it.Blocked = "Checking this folder was interrupted."
		}
	}
	if git {
		it.Warnings = append(it.Warnings, "Contains a Git project. Work that was never pushed exists only here.")
	}
	if denied {
		it.Warnings = append(it.Warnings, "Some of its contents could not be read, so Windows may refuse to move it.")
	}
	if within(p, filepath.Join(g.Home, "OneDrive")) {
		it.Warnings = append(it.Warnings, "Synced with OneDrive, so it will also be removed from the cloud and your other devices.")
	}
	if within(p, filepath.Join(g.Home, "AppData")) {
		it.Warnings = append(it.Warnings, "Belongs to an app. Close that app first.")
	}
	return it
}

// Fits returns why size more bytes must not go in the bin, or "". Windows
// makes room by erasing older items for good, so going over is refused.
func (b Bin) Fits(size int64) string {
	switch {
	case b.Off:
		return "Your Recycle Bin is turned off, so Windows would delete this permanently."
	case b.Max == 0:
		return "The Recycle Bin's size limit could not be read, so it is not safe to continue."
	case size > b.Max:
		return "This is larger than your Recycle Bin allows, so Windows would delete it permanently."
	case b.Size+size > b.Max:
		return "Not enough room left in the Recycle Bin. Empty it first, or choose less."
	}
	return ""
}

// Recycle moves an inspected item to the bin, checking it again first.
func (g *Guard) Recycle(it Item) error {
	if why := g.Check(it.Path); why != "" {
		return errors.New(why)
	}
	real, id, _, err := identity(it.Path)
	if err != nil || !strings.EqualFold(real, it.Path) || id != it.id || isLink(it.Path) {
		return errors.New("it changed since you reviewed it")
	}
	before, err := QueryBin(g.Drive)
	if err != nil {
		return err
	}
	if why := before.Fits(it.Size); why != "" {
		return errors.New(why)
	}
	opErr := shellRecycle(it.Path)
	if _, err := os.Lstat(it.Path); err == nil {
		if opErr != nil {
			return fmt.Errorf("%w (%v)", errStillThere, opErr)
		}
		return errStillThere
	}
	if after, err := QueryBin(g.Drive); err != nil || after.Items <= before.Items {
		return errNotInBin
	}
	return nil
}

// call invokes a COM method by its position in the object's method table.
func call(obj unsafe.Pointer, method int, args ...uintptr) error {
	table := *(*unsafe.Pointer)(obj)
	fn := *(*uintptr)(unsafe.Add(table, uintptr(method)*unsafe.Sizeof(uintptr(0))))
	hr, _, _ := syscall.SyscallN(fn, append([]uintptr{uintptr(obj)}, args...)...)
	if int32(hr) < 0 {
		return fmt.Errorf("Windows error 0x%x", uint32(hr))
	}
	return nil
}

func shellRecycle(path string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil || errors.Is(err, syscall.Errno(1)) {
		defer windows.CoUninitialize()
	}
	const (
		release, setFlags, deleteItem, perform, aborted = 2, 5, 18, 21, 22

		silent           = 0x4
		noConfirmation   = 0x10
		allowUndo        = 0x40
		noErrorUI        = 0x400
		noConnected      = 0x2000
		warnIfPermanent  = 0x4000 // last resort: Windows asks before a permanent delete
		recycleOnDelete  = 0x80000
		stopOnFirstError = 0x100000
	)
	var op, item unsafe.Pointer
	if hr, _, _ := coCreate.Call(uintptr(unsafe.Pointer(&clsidFileOp)), 0, 1, uintptr(unsafe.Pointer(&iidFileOp)), uintptr(unsafe.Pointer(&op))); int32(hr) < 0 {
		return fmt.Errorf("Windows error 0x%x", uint32(hr))
	}
	defer call(op, release)
	if err := call(op, setFlags, silent|noConfirmation|allowUndo|noErrorUI|noConnected|warnIfPermanent|recycleOnDelete|stopOnFirstError); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if hr, _, _ := itemFromPath.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&iidShellItem)), uintptr(unsafe.Pointer(&item))); int32(hr) < 0 {
		return fmt.Errorf("Windows error 0x%x", uint32(hr))
	}
	defer call(item, release)
	if err := call(op, deleteItem, uintptr(item), 0); err != nil {
		return err
	}
	if err := call(op, perform); err != nil {
		return err
	}
	var stopped int32
	if err := call(op, aborted, uintptr(unsafe.Pointer(&stopped))); err != nil {
		return err
	}
	if stopped != 0 {
		return errors.New("Windows stopped the operation")
	}
	return nil
}

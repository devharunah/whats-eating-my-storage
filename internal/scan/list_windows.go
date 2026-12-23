package scan

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// entry is one item as returned by a bulk directory listing.
type entry struct {
	name    string
	id      uint64
	logical int64
	alloc   int64
	mod     int64 // unix seconds
	attrs   uint32
	tag     uint32
}

const (
	nameSurrogate = 0x20000000 // set on junction and symlink reparse tags
	bufSize       = 256 << 10
)

func (e *entry) isDir() bool { return e.attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 }

// isLink reports junctions, mount points and symlinks. Cloud placeholders are
// reparse points too, but they are real content and are not links.
func (e *entry) isLink() bool {
	return e.attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && e.tag&nameSurrogate != 0
}

// Long returns the extended-length form of an absolute path.
func Long(p string) string { return `\\?\` + p }

// listDir calls fn for each entry of dir. The size on disk and file ID come
// with the listing, so no file is ever opened.
func listDir(dir string, buf []uint64, fn func(*entry)) error {
	p, err := windows.UTF16PtrFromString(Long(dir))
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	base := unsafe.Pointer(&buf[0])
	var e entry
	for {
		err := windows.GetFileInformationByHandleEx(h, windows.FileIdBothDirectoryInfo, (*byte)(base), uint32(len(buf)*8))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return nil
		}
		if err != nil {
			return err
		}
		off := uintptr(0)
		for {
			// Offsets follow FILE_ID_BOTH_DIR_INFO.
			r := unsafe.Add(base, off)
			next := *(*uint32)(r)
			nameLen := *(*uint32)(unsafe.Add(r, 60)) / 2
			name := unsafe.Slice((*uint16)(unsafe.Add(r, 104)), nameLen)
			dot := nameLen == 1 && name[0] == '.' || nameLen == 2 && name[0] == '.' && name[1] == '.'
			if !dot {
				ft := *(*windows.Filetime)(unsafe.Add(r, 24))
				e = entry{
					name:    windows.UTF16ToString(name),
					id:      *(*uint64)(unsafe.Add(r, 96)),
					logical: *(*int64)(unsafe.Add(r, 40)),
					alloc:   *(*int64)(unsafe.Add(r, 48)),
					mod:     ft.Nanoseconds() / 1e9,
					attrs:   *(*uint32)(unsafe.Add(r, 56)),
				}
				if e.attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
					e.tag = *(*uint32)(unsafe.Add(r, 64)) // EaSize holds the tag
				}
				fn(&e)
			}
			if next == 0 {
				break
			}
			off += uintptr(next)
		}
	}
}

// Usage returns total and free bytes of the volume holding root.
func Usage(root string) (total, free int64, err error) {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0, 0, err
	}
	var avail, t, f uint64
	err = windows.GetDiskFreeSpaceEx(p, &avail, &t, &f)
	return int64(t), int64(f), err
}

// EnableBackupPrivilege lets an administrator process list folders whose
// permissions would otherwise block it. It fails harmlessly for normal users.
func EnableBackupPrivilege() error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	name, _ := windows.UTF16PtrFromString("SeBackupPrivilege")
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if err := windows.LookupPrivilegeValue(nil, name, &tp.Privileges[0].Luid); err != nil {
		return err
	}
	return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}

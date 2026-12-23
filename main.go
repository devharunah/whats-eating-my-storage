// Storage viewer: shows what is using the space on this laptop.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"storageviewer/internal/api"
	"storageviewer/internal/scan"
	"storageviewer/internal/security"
)

//go:embed all:web/dist
var dist embed.FS

// version is set when a release is built.
var version = "dev"

func main() {
	noOpen := flag.Bool("no-open", false, "print the address instead of opening the browser")
	adminScan := flag.String("admin-scan", "", "internal: scan and save into this folder, then exit")
	adminCheck := flag.String("admin-check", "", "internal: write the security facts into this folder, then exit")
	port := flag.Int("port", 0, "port to use (default: any free one)")
	flag.Parse()

	drive := os.Getenv("SystemDrive") + `\`
	if *adminScan != "" {
		if err := scanTo(*adminScan, drive); err != nil {
			os.Exit(1)
		}
		return
	}
	if *adminCheck != "" {
		b, err := security.Collect(context.Background())
		if err == nil {
			err = os.WriteFile(filepath.Join(*adminCheck, factsFile), b, 0o600)
		}
		if err != nil {
			os.Exit(1)
		}
		return
	}
	if err := serve(drive, *port, *noOpen); err != nil {
		p, _ := windows.UTF16PtrFromString("The storage viewer could not start.\n\n" + err.Error())
		c, _ := windows.UTF16PtrFromString("Storage viewer")
		windows.MessageBox(0, p, c, windows.MB_ICONERROR)
		os.Exit(1)
	}
}

func serve(drive string, port int, noOpen bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	data, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		return err
	}
	data = filepath.Join(data, "StorageViewer")
	ui, err := fs.Sub(dist, "web/dist")
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	done := make(chan struct{}, 1)
	quit := func() {
		select {
		case done <- struct{}{}:
		default:
		}
	}
	s := &api.Server{Version: version, Token: api.NewToken(), Host: l.Addr().String(), Drive: drive, Home: home,
		File: filepath.Join(data, "scan.gob.gz"), UI: ui, Shell: shell{data}, Quit: quit}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go s.LoadSaved()
	go srv.Serve(l)

	// The token is in the fragment, which browsers never send anywhere.
	addr := "http://" + s.Host + "/#" + s.Token
	if noOpen {
		fmt.Println(addr)
	} else if err := (shell{}).OpenURI(addr); err != nil {
		return err
	}
	// With no window of its own, the program closes once the page has been
	// gone for a while. Counting ticks avoids closing right after sleep.
	idle := 0
	for {
		select {
		case <-done:
			return srv.Close()
		case <-time.After(time.Minute):
			if s.Idle() > 90*time.Second && !s.Busy() {
				idle++
			} else {
				idle = 0
			}
			if idle >= 10 {
				return srv.Close()
			}
		}
	}
}

// The administrator helper only scans: it reports progress and saves the
// result to files, so nothing that runs as administrator accepts requests.
type adminStatus struct {
	Files, Dirs, Bytes int64
	Current, Error     string
}

const (
	statusFile = "admin-status.json"
	cancelFile = "admin-cancel"
	scanFile   = "scan.gob.gz"
	factsFile  = "admin-facts.json"
)

func scanTo(dir, drive string) error {
	scan.EnableBackupPrivilege()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &scan.Progress{}
	report := func(msg string) {
		cur, _ := p.Current.Load().(string)
		b, _ := json.Marshal(adminStatus{p.Files.Load(), p.Dirs.Load(), p.Bytes.Load(), cur, msg})
		os.WriteFile(filepath.Join(dir, statusFile), b, 0o600)
	}
	go func() {
		for ctx.Err() == nil {
			report("")
			if _, err := os.Stat(filepath.Join(dir, cancelFile)); err == nil {
				cancel()
			}
			time.Sleep(500 * time.Millisecond)
		}
	}()
	r, err := scan.Run(ctx, drive, p)
	if err == nil {
		r.Elevated = true
		err = r.Save(filepath.Join(dir, scanFile))
	}
	cancel()
	if err != nil {
		time.Sleep(600 * time.Millisecond) // let the reporter finish first
		report(err.Error())
	}
	return err
}

type shell struct{ data string }

func (shell) Reveal(path string) error {
	// Explorer does its own argument parsing, so the line is built by hand.
	// The caller has checked that path holds no quotes.
	c := exec.Command("explorer.exe")
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe /select,"` + path + `"`}
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	return nil
}

func (shell) OpenURI(uri string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	p, err := windows.UTF16PtrFromString(uri)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, p, nil, nil, windows.SW_SHOWNORMAL)
}

type shellExecuteInfo struct {
	size      uint32
	mask      uint32
	hwnd      uintptr
	verb      *uint16
	file      *uint16
	params    *uint16
	dir       *uint16
	show      int32
	inst      uintptr
	idList    uintptr
	class     *uint16
	classKey  uintptr
	hotKey    uint32
	iconOrMon uintptr
	process   windows.Handle
}

var shellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

var errNoPermission = errors.New("Administrator permission was not given, so nothing changed.")

// runAdmin starts this program as administrator with args, after Windows asks
// the user. It calls tick twice a second and returns the exit code.
func (s shell) runAdmin(args string, tick func()) (uint32, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{mask: 0x40 | 0x400, show: windows.SW_HIDE} // keep the process handle, no error box
	info.size = uint32(unsafe.Sizeof(info))
	info.verb, _ = windows.UTF16PtrFromString("runas")
	info.file, _ = windows.UTF16PtrFromString(exe)
	info.params, _ = windows.UTF16PtrFromString(args)
	if ok, _, e := shellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); ok == 0 {
		if errors.Is(e, windows.ERROR_CANCELLED) {
			return 0, errNoPermission
		}
		return 0, fmt.Errorf("starting as administrator: %w", e)
	}
	defer windows.CloseHandle(info.process)
	for {
		ev, err := windows.WaitForSingleObject(info.process, 500)
		tick()
		if err != nil {
			return 0, err
		}
		if ev == windows.WAIT_OBJECT_0 {
			break
		}
	}
	var code uint32
	err = windows.GetExitCodeProcess(info.process, &code)
	return code, err
}

// Elevate scans the drive as administrator.
func (s shell) Elevate(ctx context.Context, p *scan.Progress) error {
	if err := os.MkdirAll(s.data, 0o700); err != nil {
		return err
	}
	status, stop := filepath.Join(s.data, statusFile), filepath.Join(s.data, cancelFile)
	os.Remove(status)
	os.Remove(stop)
	defer os.Remove(status)
	defer os.Remove(stop)
	var st adminStatus
	code, err := s.runAdmin("-admin-scan "+syscall.EscapeArg(s.data), func() {
		if ctx.Err() != nil {
			os.WriteFile(stop, nil, 0o600)
		}
		if b, e := os.ReadFile(status); e == nil && json.Unmarshal(b, &st) == nil {
			p.Files.Store(st.Files)
			p.Dirs.Store(st.Dirs)
			p.Bytes.Store(st.Bytes)
			p.Current.Store(st.Current)
		}
	})
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && code != 0 {
		err = errors.New("The administrator scan failed. " + st.Error)
	}
	return err
}

// Facts gathers what the security check needs. As administrator it can also
// see what Defender has been told to ignore.
func (s shell) Facts(ctx context.Context, admin bool) ([]byte, error) {
	if !admin {
		return security.Collect(ctx)
	}
	if err := os.MkdirAll(s.data, 0o700); err != nil {
		return nil, err
	}
	file := filepath.Join(s.data, factsFile)
	os.Remove(file)
	defer os.Remove(file)
	code, err := s.runAdmin("-admin-check "+syscall.EscapeArg(s.data), func() {})
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, errors.New("The administrator check failed.")
	}
	return os.ReadFile(file)
}

// DefenderScan runs Microsoft Defender on one path.
func (shell) DefenderScan(ctx context.Context, path string) (bool, error) {
	return security.DefenderScan(ctx, path)
}

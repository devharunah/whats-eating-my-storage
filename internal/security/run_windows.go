package security

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

//go:embed collect.ps1
var script string

func hidden(ctx context.Context, exe string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, exe, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c
}

// Collect gathers the facts as JSON. It only reads.
func Collect(ctx context.Context) ([]byte, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	c := hidden(ctx, filepath.Join(dir, `WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", "& ([scriptblock]::Create([Console]::In.ReadToEnd()))")
	c.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if ctx.Err() != nil {
		return nil, errors.New("the security check took too long")
	}
	out = bytes.TrimSpace(out)
	if err != nil || !json.Valid(out) || len(out) == 0 {
		return nil, fmt.Errorf("the security check could not finish: %v %s", err, clip(stderr.String()))
	}
	return out, nil
}

// DefenderScan runs Microsoft Defender on path. Defender may remove what it finds.
func DefenderScan(ctx context.Context, path string) (found bool, err error) {
	if _, err := os.Lstat(path); err != nil {
		return false, errors.New("the file is no longer there")
	}
	tool := filepath.Join(os.Getenv("ProgramFiles"), `Windows Defender\MpCmdRun.exe`)
	newer, _ := filepath.Glob(filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows Defender\Platform\[0-9]*\MpCmdRun.exe`))
	var latest int64
	for _, p := range newer {
		if fi, err := os.Stat(p); err == nil && fi.ModTime().Unix() > latest {
			tool, latest = p, fi.ModTime().Unix()
		}
	}
	err = hidden(ctx, tool, "-Scan", "-ScanType", "3", "-File", path).Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 2 {
		return true, nil // threats found, or some could not be removed
	}
	return false, err
}

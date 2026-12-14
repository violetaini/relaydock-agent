package util

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func DetachedProcessAttributes() *syscall.SysProcAttr { return nil }

func ReplaceCurrentProcess(string, []string, []string) error {
	return errors.New("in-place process replacement is unavailable on Windows")
}

// CleanupStaleUpgradeArtifacts removes leftover ".old" executables left behind after
// a previous Windows self-upgrade swap once the old binary is no longer locked.
func CleanupStaleUpgradeArtifacts() {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return
	}
	_ = os.Remove(exe + ".old")
}

func encodePowerShellCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// SpawnDetachedWindowsRestart spawns a detached PowerShell helper that waits for the
// current PID to exit and then starts either the RelayDock Agent scheduled task or the
// upgraded binary directly with the same arguments.
func SpawnDetachedWindowsRestart(exePath string, args []string) error {
	var argQuoted []string
	for _, a := range args {
		argQuoted = append(argQuoted, psSingleQuote(a))
	}
	argArrayLiteral := "@(" + strings.Join(argQuoted, ", ") + ")"
	dir := filepath.Dir(exePath)
	script := fmt.Sprintf(`
$oldPid = %d
for ($i = 0; $i -lt 50; $i++) {
    if (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 100
}
$task = Get-ScheduledTask -TaskName 'RelayDock Agent' -ErrorAction SilentlyContinue
if ($null -ne $task) {
    for ($j = 0; $j -lt 20; $j++) {
        $t = Get-ScheduledTask -TaskName 'RelayDock Agent' -ErrorAction SilentlyContinue
        if ($null -eq $t -or $t.State -ne 'Running') { break }
        Start-Sleep -Milliseconds 150
    }
    Start-ScheduledTask -TaskName 'RelayDock Agent'
} else {
    $argList = %s
    if ($argList.Count -gt 0) {
        Start-Process -FilePath %s -ArgumentList $argList -WorkingDirectory %s -WindowStyle Hidden
    } else {
        Start-Process -FilePath %s -WorkingDirectory %s -WindowStyle Hidden
    }
}
`, os.Getpid(), argArrayLiteral, psSingleQuote(exePath), psSingleQuote(dir), psSingleQuote(exePath), psSingleQuote(dir))

	encoded := encodePowerShellCommand(script)
	run := func(flags uint32) error {
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: flags,
		}
		return cmd.Start()
	}

	const baseFlags = windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS
	if err := run(windows.CREATE_BREAKAWAY_FROM_JOB | baseFlags); err != nil {
		if err2 := run(baseFlags); err2 != nil {
			return fmt.Errorf("spawn detached restart (pid=%s): %w", strconv.Itoa(os.Getpid()), err2)
		}
	}
	return nil
}

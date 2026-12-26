//go:build linux

package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/violetaini/relaydock-agent/internal/util"
)

const webSSHPolicyPath = "/etc/relaydock-agent/webssh.yaml"

type webSSHSystemTools struct {
	systemdRun string
	systemctl  string
	envBin     string
	shBin      string
	unit       string
}

func resolveTrustedExecutable(candidates ...string) string {
	for _, candidate := range candidates {
		st, err := os.Stat(candidate)
		if err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return candidate
		}
	}
	return ""
}

type webSSHFileMeta struct {
	exists  bool
	modUnix int64
	size    int64
	mode    os.FileMode
	uid     uint32
	ino     uint64
}

type webSSHPolicyCacheEntry struct {
	enabledByDefault bool
	dir              webSSHFileMeta
	file             webSSHFileMeta
	enabled          bool
}

type webSSHPolicyCache struct {
	mu      sync.Mutex
	entries map[string]webSSHPolicyCacheEntry
}

var defaultWebSSHPolicyCache = webSSHPolicyCache{
	entries: make(map[string]webSSHPolicyCacheEntry),
}

func statWebSSHFileMeta(path string) (webSSHFileMeta, bool) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return webSSHFileMeta{exists: false}, true
	}
	if err != nil {
		return webSSHFileMeta{}, false
	}
	meta := webSSHFileMeta{
		exists:  true,
		modUnix: info.ModTime().UnixNano(),
		size:    info.Size(),
		mode:    info.Mode(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		meta.uid = st.Uid
		meta.ino = st.Ino
	}
	return meta, true
}

func (c *webSSHPolicyCache) read(path string, enabledByDefault bool) bool {
	dirMeta, dirOK := statWebSSHFileMeta(filepath.Dir(path))
	fileMeta, fileOK := statWebSSHFileMeta(path)
	if dirOK && fileOK {
		c.mu.Lock()
		if entry, ok := c.entries[path]; ok &&
			entry.enabledByDefault == enabledByDefault &&
			entry.dir == dirMeta &&
			entry.file == fileMeta {
			enabled := entry.enabled
			c.mu.Unlock()
			return enabled
		}
		c.mu.Unlock()
	}
	enabled := readWebSSHPolicyWithDefault(path, enabledByDefault)
	if dirOK && fileOK {
		c.mu.Lock()
		if c.entries == nil {
			c.entries = make(map[string]webSSHPolicyCacheEntry)
		}
		c.entries[path] = webSSHPolicyCacheEntry{
			enabledByDefault: enabledByDefault,
			dir:              dirMeta,
			file:             fileMeta,
			enabled:          enabled,
		}
		c.mu.Unlock()
	}
	return enabled
}

func webSSHOperatorEnabled(string) bool {
	if util.IsPortableAgent() {
		return readWebSSHPolicyWithDefault(openWrtWebSSHPolicyPath, false)
	}
	return readWebSSHPolicy(webSSHPolicyPath)
}

// webSSHOperatorEnabledCached avoids reopening and YAML-parsing webssh.yaml on
// every 2-second diagnostic tick when directory and file metadata are unchanged.
// Session open and active-session checks still call uncached webSSHOperatorEnabled.
func webSSHOperatorEnabledCached(string) bool {
	if util.IsPortableAgent() {
		return defaultWebSSHPolicyCache.read(openWrtWebSSHPolicyPath, false)
	}
	return defaultWebSSHPolicyCache.read(webSSHPolicyPath, true)
}

func readWebSSHPolicy(path string) bool {
	return readWebSSHPolicyWithDefault(path, true)
}

func readWebSSHPolicyWithDefault(path string, enabledByDefault bool) bool {
	dir, err := os.Lstat(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return enabledByDefault
	}
	if err != nil || !dir.IsDir() || !webSSHOwnedByRoot(dir) || dir.Mode().Perm()&0o022 != 0 {
		return false
	}
	const limit = 4096
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return enabledByDefault
	}
	if err != nil || !info.Mode().IsRegular() || !webSSHOwnedByRoot(info) || info.Mode().Perm() != 0o600 || info.Size() > limit {
		return false
	}
	// O_NOFOLLOW and O_NONBLOCK avoid following replacements or blocking on a FIFO.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || actual.Mode().Perm() != 0o600 || !webSSHOwnedByRoot(actual) {
		return false
	}
	return decodeWebSSHPolicy(io.LimitReader(f, limit+1))
}

func webSSHOwnedByRoot(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

// Older official installers or relative WorkingDirectory config writes could leave credentials
// readable by non-root users; tighten regular root-owned config files to 0600 in place.
func protectDefaultWebSSHConfig(path string) {
	if path == "" || os.Geteuid() != 0 {
		return
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return
	}
	clean := filepath.Clean(absPath)
	if resolved, evalErr := filepath.EvalSymlinks(clean); evalErr == nil {
		clean = filepath.Clean(resolved)
	}
	base := filepath.Base(clean)
	if base != "config.yaml" && base != "config.yml" {
		return
	}
	dir, err := os.Lstat(filepath.Dir(clean))
	if err != nil || !dir.IsDir() || !webSSHOwnedByRoot(dir) || dir.Mode().Perm()&0o002 != 0 {
		return
	}
	f, err := os.OpenFile(clean, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() && webSSHOwnedByRoot(info) && info.Mode().Perm()&0o077 != 0 &&
		info.Sys().(*syscall.Stat_t).Nlink == 1 {
		_ = f.Chmod(0o600)
	}
}

func webSSHServiceUnitFromCgroup(cgroup string) string {
	for _, rawLine := range strings.Split(cgroup, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		_, path, ok := strings.Cut(line, ":")
		if ok {
			if _, suffix, found := strings.Cut(path, ":"); found {
				path = suffix
			}
		} else {
			path = line
		}
		base := filepath.Base(strings.TrimSpace(path))
		if base == "relaydock-agent.service" || base == "arcway-agent.service" || base == "relaydock-probe.service" {
			return base
		}
	}
	return ""
}

func resolveWebSSHWorkerTools(configPath string) (webSSHSystemTools, string) {
	if os.Geteuid() != 0 {
		return webSSHSystemTools{}, "not_root"
	}
	if configPath == "" {
		return webSSHSystemTools{}, "empty_config_path"
	}
	protectDefaultWebSSHConfig(configPath)
	config, err := os.Stat(configPath)
	if err != nil {
		return webSSHSystemTools{}, fmt.Sprintf("config_stat_error:%v", err)
	}
	if !config.Mode().IsRegular() || config.Mode().Perm()&0o077 != 0 {
		return webSSHSystemTools{}, fmt.Sprintf("config_permissions:%04o", config.Mode().Perm())
	}
	if !webSSHOwnedByRoot(config) {
		return webSSHSystemTools{}, "config_not_root_owned"
	}
	systemdDir, err := os.Stat("/run/systemd/system")
	if err != nil || !systemdDir.IsDir() {
		return webSSHSystemTools{}, "systemd_not_running"
	}
	systemdRun := resolveTrustedExecutable("/usr/bin/systemd-run", "/bin/systemd-run")
	if systemdRun == "" {
		return webSSHSystemTools{}, "missing_systemd_run"
	}
	systemctl := resolveTrustedExecutable("/usr/bin/systemctl", "/bin/systemctl")
	if systemctl == "" {
		return webSSHSystemTools{}, "missing_systemctl"
	}
	envBin := resolveTrustedExecutable("/usr/bin/env", "/bin/env")
	shBin := resolveTrustedExecutable("/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/sh")
	if envBin == "" || shBin == "" {
		return webSSHSystemTools{}, "missing_shell_tools"
	}
	unit := ""
	if cgroup, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		unit = webSSHServiceUnitFromCgroup(string(cgroup))
	}
	return webSSHSystemTools{
		systemdRun: systemdRun,
		systemctl:  systemctl,
		envBin:     envBin,
		shBin:      shBin,
		unit:       unit,
	}, ""
}

func webSSHWorkerDiagnostic(configPath string) (bool, string) {
	if util.IsPortableAgent() {
		_, reason := resolveOpenWrtWebSSH(configPath)
		return reason == "", reason
	}
	_, reason := resolveWebSSHWorkerTools(configPath)
	return reason == "", reason
}

type systemdTerminal struct {
	*os.File
	command   *exec.Cmd
	unit      string
	systemctl string
}

func webSSHWorkerArgs(unit string, tools webSSHSystemTools) []string {
	args := []string{"--quiet", "--collect", "--pty", "--wait", "--service-type=exec", "--unit=" + unit,
		"--uid=0", "--gid=0", "--working-directory=/root",
		"--property=KillMode=control-group", "--property=TimeoutStopSec=3s", "--property=RuntimeMaxSec=1h"}
	if tools.unit != "" {
		args = append(args, "--property=BindsTo="+tools.unit, "--property=After="+tools.unit)
	}
	return append(args, "--", tools.envBin, "-i", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"TERM=xterm-256color", "LANG=C.UTF-8", "HOME=/root", "USER=root", "LOGNAME=root", tools.shBin, "-il")
}

func startWebSSHWorker(ctx context.Context, id, configPath string) (webSSHTerminal, error) {
	if _, err := hex.DecodeString(id); err != nil || len(id) != 24 || !webSSHOperatorEnabled(configPath) || ctx.Err() != nil {
		return nil, errors.New("terminal worker unavailable")
	}
	if util.IsPortableAgent() {
		cgroup, reason := resolveOpenWrtWebSSH(configPath)
		if reason != "" {
			return nil, fmt.Errorf("terminal worker unavailable: %s", reason)
		}
		return startOpenWrtWebSSHWorker(ctx, cgroup, id)
	}
	tools, reason := resolveWebSSHWorkerTools(configPath)
	if reason != "" {
		return nil, fmt.Errorf("terminal worker unavailable: %s", reason)
	}
	unit := "rdssh-" + id + ".service"
	cmd := exec.Command(tools.systemdRun, webSSHWorkerArgs(unit, tools)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TERM=xterm-256color", "LANG=C.UTF-8"}
	file, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: 80, Rows: 24})
	if err != nil {
		return nil, err
	}
	t := &systemdTerminal{File: file, command: cmd, unit: unit, systemctl: tools.systemctl}
	ready, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for ready.Err() == nil {
		pid, err := exec.CommandContext(ready, tools.systemctl, "show", "--value", "--property=MainPID", "--", unit).Output()
		mainPID, parseErr := strconv.Atoi(strings.TrimSpace(string(pid)))
		if err == nil && parseErr == nil && mainPID > 1 && webSSHOperatorEnabled(configPath) {
			return t, nil
		}
		select {
		case <-ready.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	_ = t.Close()
	return nil, errors.New("terminal worker did not start")
}

func (t *systemdTerminal) Resize(cols, rows uint16) error {
	return pty.Setsize(t.File, &pty.Winsize{Cols: cols, Rows: rows})
}

func (t *systemdTerminal) Close() error {
	_ = t.File.Close()
	_ = t.command.Process.Kill()
	_ = t.command.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, t.systemctl, "stop", "--", t.unit).Run()
}

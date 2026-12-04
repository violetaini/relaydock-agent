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
	"syscall"
	"time"

	"github.com/creack/pty"
	"gopkg.in/yaml.v3"
)

const webSSHPolicyPath = "/etc/relaydock-agent/webssh.yaml"

type webSSHSystemTools struct {
	systemdRun  string
	systemctl   string
	envBin      string
	shBin       string
	unit        string
	protectProc bool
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

func webSSHOperatorEnabled() bool { return readWebSSHPolicy(webSSHPolicyPath) }

func readWebSSHPolicy(path string) bool {
	dir, err := os.Lstat(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil || !dir.IsDir() || !webSSHOwnedByRoot(dir) || dir.Mode().Perm()&0o022 != 0 {
		return false
	}
	const limit = 4096
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return true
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

func decodeWebSSHPolicy(r io.Reader) bool {
	var policy struct {
		Enabled *bool `yaml:"webssh_enabled"`
	}
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	return d.Decode(&policy) == nil && d.Decode(new(any)) == io.EOF && policy.Enabled != nil && *policy.Enabled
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
		if base == "relaydock-agent.service" || base == "arcway-agent.service" {
			return base
		}
	}
	return ""
}

func webSSHSystemdMajorVersion(systemctlPath string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, systemctlPath, "--version").Output()
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(out))
	if len(fields) >= 2 {
		if ver, err := strconv.Atoi(fields[1]); err == nil {
			return ver
		}
	}
	return 0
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
	shBin := resolveTrustedExecutable("/bin/sh", "/usr/bin/sh")
	if envBin == "" || shBin == "" {
		return webSSHSystemTools{}, "missing_shell_tools"
	}
	unit := ""
	if cgroup, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		unit = webSSHServiceUnitFromCgroup(string(cgroup))
	}
	return webSSHSystemTools{
		systemdRun:  systemdRun,
		systemctl:   systemctl,
		envBin:      envBin,
		shBin:       shBin,
		unit:        unit,
		protectProc: webSSHSystemdMajorVersion(systemctl) >= 247,
	}, ""
}

func webSSHWorkerDiagnostic(configPath string) (bool, string) {
	_, reason := resolveWebSSHWorkerTools(configPath)
	return reason == "", reason
}

func webSSHWorkerAvailable(configPath string) bool {
	ok, _ := webSSHWorkerDiagnostic(configPath)
	return ok
}

type systemdTerminal struct {
	*os.File
	command   *exec.Cmd
	unit      string
	systemctl string
}

func webSSHWorkerArgs(user string, tools webSSHSystemTools, configFiles ...string) []string {
	home := "/run/" + user
	args := []string{"--quiet", "--collect", "--pty", "--wait", "--service-type=exec", "--unit=" + user + ".service",
		"--property=DynamicUser=yes", "--property=User=" + user, "--property=Group=" + user,
		"--property=RuntimeDirectory=" + user, "--property=RuntimeDirectoryMode=0700", "--property=UMask=0077",
		"--property=KillMode=control-group", "--property=TimeoutStopSec=3s", "--property=RuntimeMaxSec=1h",
		"--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=", "--property=PrivateTmp=yes",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes",
		"--property=ProtectKernelTunables=yes", "--property=ProtectKernelModules=yes", "--property=ProtectControlGroups=yes",
		"--property=RestrictSUIDSGID=yes", "--property=RestrictNamespaces=yes", "--property=TasksMax=64",
		"--property=PrivateDevices=yes", "--property=PrivateNetwork=yes",
		"--property=RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK", "--property=MemoryMax=256M",
		"--working-directory=" + home}
	if tools.unit != "" {
		args = append(args, "--property=BindsTo="+tools.unit, "--property=After="+tools.unit)
	}
	if tools.protectProc {
		args = append(args, "--property=ProtectProc=invisible")
	}
	configFiles = append(configFiles, "-/var/lib/relaydock-agent", "-/etc/relaydock-agent", "-/var/lib/arcway-agent", "-/etc/arcway-agent")
	args = append(args, "--property=InaccessiblePaths="+strings.Join(configFiles, " "))
	return append(args, "--", tools.envBin, "-i", "PATH=/usr/bin:/bin", "TERM=xterm-256color", "LANG=C.UTF-8",
		"HOME="+home, "USER="+user, "LOGNAME="+user, "HISTFILE=/dev/null", tools.shBin, "-i")
}

func startWebSSHWorker(ctx context.Context, id, configPath string) (webSSHTerminal, error) {
	if _, err := hex.DecodeString(id); err != nil || len(id) != 24 || !webSSHOperatorEnabled() || ctx.Err() != nil {
		return nil, errors.New("terminal worker unavailable")
	}
	tools, reason := resolveWebSSHWorkerTools(configPath)
	if reason != "" {
		return nil, fmt.Errorf("terminal worker unavailable: %s", reason)
	}
	configFile, err := filepath.Abs(configPath)
	if err != nil || strings.ContainsAny(configFile, " \r\n\t'\"%\\") {
		return nil, errors.New("terminal worker configuration unavailable")
	}
	resolved, err := filepath.EvalSymlinks(configFile)
	if err != nil || strings.ContainsAny(resolved, " \r\n\t'\"%\\") {
		return nil, errors.New("terminal worker configuration unavailable")
	}
	files := []string{configFile}
	if resolved != configFile {
		files = append(files, resolved)
	}
	user := "rdssh-" + id
	unit := user + ".service"
	cmd := exec.Command(tools.systemdRun, webSSHWorkerArgs(user, tools, files...)...)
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
		if err == nil && webSSHProcessUsesDynamicAccount(strings.TrimSpace(string(pid))) && webSSHOperatorEnabled() {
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

func webSSHProcessUsesDynamicAccount(pid string) bool {
	if value, err := strconv.Atoi(pid); err != nil || value <= 1 {
		return false
	}
	status, err := os.ReadFile(filepath.Join("/proc", pid, "status"))
	if err != nil {
		return false
	}
	return webSSHDynamicCredentials(string(status))
}

func webSSHDynamicCredentials(status string) bool {
	var uid, gid string
	var groups []string
	noNewPrivs, noCaps := false, false
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "Uid:":
			uid = webSSHDynamicID(fields[1:])
		case "Gid:":
			gid = webSSHDynamicID(fields[1:])
		case "Groups:":
			groups = fields[1:]
		case "NoNewPrivs:":
			noNewPrivs = len(fields) == 2 && fields[1] == "1"
		case "CapEff:":
			noCaps = len(fields) == 2 && strings.Trim(fields[1], "0") == ""
		}
	}
	return uid != "" && uid == gid && (len(groups) == 0 || len(groups) == 1 && groups[0] == gid) && noNewPrivs && noCaps
}

func webSSHDynamicID(values []string) string {
	if len(values) != 4 || values[0] != values[1] || values[0] != values[2] || values[0] != values[3] {
		return ""
	}
	id, err := strconv.Atoi(values[0])
	if err != nil || id < 61184 || id > 65519 {
		return ""
	}
	return values[0]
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

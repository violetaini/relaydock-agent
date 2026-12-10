//go:build linux

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/creack/pty"
)

const openWrtWebSSHPolicyPath = "/etc/relaydock-portable/webssh.yaml"

func resolveOpenWrtWebSSH(configPath string) (string, string) {
	init, err := os.Readlink("/proc/1/exe")
	if err != nil || filepath.Base(init) != "procd" {
		return "", "requires_openwrt_procd"
	}
	if os.Geteuid() != 0 {
		return "", "not_root"
	}
	config, err := os.Lstat(configPath)
	if err != nil || !config.Mode().IsRegular() || config.Mode().Perm() != 0600 || !webSSHOwnedByRoot(config) {
		return "", "openwrt_config_not_private"
	}
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", "openwrt_cgroup_unavailable"
	}
	for _, line := range strings.Split(string(membership), "\n") {
		path, found := strings.CutPrefix(line, "0::/services/relaydock-portable/")
		if !found || path == "" || filepath.Base(path) != path || !filepath.IsLocal(path) {
			continue
		}
		group := filepath.Join("/sys/fs/cgroup/services/relaydock-portable", path)
		if _, err := os.Stat(filepath.Join(group, "cgroup.kill")); err == nil {
			return group, ""
		}
	}
	return "", "openwrt_cgroup_unavailable"
}

type openWrtTerminal struct {
	*os.File
	command *exec.Cmd
	group   string
}

func startOpenWrtWebSSHWorker(ctx context.Context, parent, id string) (webSSHTerminal, error) {
	group := filepath.Join(parent, "rdssh-"+id)
	if err := os.Mkdir(group, 0700); err != nil {
		return nil, fmt.Errorf("create WebSSH cgroup: %w", err)
	}
	directory, err := os.Open(group)
	if err != nil {
		_ = os.Remove(group)
		return nil, err
	}
	defer directory.Close()
	command := exec.CommandContext(ctx, "/bin/sh", "-i")
	command.Dir = "/root"
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm-256color", "HOME=/root", "USER=root", "LOGNAME=root"}
	// Create the shell in its session cgroup so even a background process is included in teardown.
	command.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(directory.Fd()), Pdeathsig: syscall.SIGKILL}
	file, err := pty.StartWithSize(command, &pty.Winsize{Cols: 80, Rows: 24})
	if err != nil {
		_ = os.Remove(group)
		return nil, err
	}
	return &openWrtTerminal{File: file, command: command, group: group}, nil
}

func (t *openWrtTerminal) Resize(cols, rows uint16) error {
	return pty.Setsize(t.File, &pty.Winsize{Cols: cols, Rows: rows})
}

func (t *openWrtTerminal) Close() error {
	_ = t.File.Close()
	if err := os.WriteFile(filepath.Join(t.group, "cgroup.kill"), []byte("1"), 0); err != nil {
		_ = t.command.Process.Kill()
		_ = t.command.Wait()
		return err
	}
	_ = t.command.Wait()
	until := time.Now().Add(time.Second)
	for {
		err := os.Remove(t.group)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		if time.Now().After(until) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

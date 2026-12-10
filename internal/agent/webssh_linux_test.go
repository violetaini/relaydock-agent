//go:build linux

package agent

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWebSSHLocalPolicy(t *testing.T) {
	for input, enabled := range map[string]bool{
		"webssh_enabled: true\n":                             true,
		"webssh_enabled: false\n":                            false,
		"webssh_enabled: null\n":                             false,
		"webssh_enabled: maybe\n":                            false,
		"webssh_enabld: true\n":                              false,
		"webssh_enabled: true\n---\nwebssh_enabled: false\n": false,
	} {
		if got := decodeWebSSHPolicy(strings.NewReader(input)); got != enabled {
			t.Errorf("policy %q = %v, want %v", input, got, enabled)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("ownership checks require root on an isolated Linux test host")
	}
	path := filepath.Join(t.TempDir(), "webssh.yaml")
	if !readWebSSHPolicy(path) {
		t.Fatal("missing local policy must default to enabled")
	}
	if readWebSSHPolicyWithDefault(path, false) {
		t.Fatal("OpenWrt WebSSH must require local opt-in")
	}
	if err := os.WriteFile(path, []byte("webssh_enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if readWebSSHPolicy(path) {
		t.Fatal("explicit local disable was ignored")
	}
	if err := os.WriteFile(path, []byte("webssh_enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !readWebSSHPolicy(path) {
		t.Fatal("trusted policy did not enable WebSSH")
	}
	if !readWebSSHPolicyWithDefault(path, false) {
		t.Fatal("trusted policy did not enable OpenWrt WebSSH")
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if readWebSSHPolicy(path) {
		t.Fatal("accepted a writable policy file")
	}
}

func TestWebSSHSystemdTerminalLifecycle(t *testing.T) {
	configPath := os.Getenv("RELAYDOCK_WEBSSH_SYSTEMD_TEST_CONFIG")
	if configPath == "" {
		t.Skip("requires an isolated relaydock-agent.service and a synthetic agent config file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id := fmt.Sprintf("%024x", time.Now().UnixNano())
	terminal, err := startWebSSHWorker(ctx, id, configPath)
	if err != nil {
		t.Fatal(err)
	}
	assertWebSSHTerminalLifecycle(t, ctx, terminal)
}

func TestOpenWrtWebSSHTerminalLifecycle(t *testing.T) {
	group := os.Getenv("RELAYDOCK_WEBSSH_OPENWRT_TEST_CGROUP")
	if group == "" {
		t.Skip("requires an OpenWrt cgroup with writable child groups")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	terminal, err := startOpenWrtWebSSHWorker(ctx, group, fmt.Sprintf("%024x", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	assertWebSSHTerminalLifecycle(t, ctx, terminal)
}

func assertWebSSHTerminalLifecycle(t *testing.T, ctx context.Context, terminal webSSHTerminal) {
	t.Helper()
	defer terminal.Close()
	if err := terminal.Resize(104, 32); err != nil {
		t.Fatal(err)
	}
	input := "unset HISTFILE; printf 'RD%s=' 'UID'; id -u; " +
		"printf 'RD%s=' 'CWD'; pwd; " +
		"sleep 60 & printf 'RD%s=%s\\n' 'PID' \"$!\"\n"
	if _, err := terminal.Write([]byte(input)); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 20)
	go func() {
		defer close(lines)
		scan := bufio.NewScanner(terminal)
		for scan.Scan() {
			select {
			case lines <- scan.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	uid, pid := -1, 0
	var cwd string
	var output []string
	for uid < 0 || pid == 0 || cwd == "" {
		select {
		case line, open := <-lines:
			if !open {
				t.Fatalf("terminal ended before the smoke check completed: %q", output)
			}
			output = append(output, line)
			if _, raw, found := strings.Cut(line, "RDUID="); found {
				if value, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
					uid = value
				}
			}
			if _, raw, found := strings.Cut(line, "RDPID="); found {
				pid, _ = strconv.Atoi(strings.TrimSpace(raw))
			}
			if _, raw, found := strings.Cut(line, "RDCWD="); found {
				cwd = strings.TrimSpace(raw)
			}
		case <-ctx.Done():
			t.Fatalf("terminal smoke check timed out: %q", output)
		}
	}
	if uid != 0 || cwd != "/root" {
		t.Fatalf("expected root login in /root, got UID %d in %s", uid, cwd)
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
		t.Fatalf("test child wasn't running before terminal close: %v", err)
	}
	_ = terminal.Close()
	for ctx.Err() == nil {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); os.IsNotExist(err) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("child %d survived terminal close", pid)
}

func TestWebSSHServiceUnitFromCgroup(t *testing.T) {
	cases := map[string]string{
		"0::/system.slice/relaydock-probe.service\n":                       "relaydock-probe.service",
		"0::/system.slice/relaydock-agent.service\n":                       "relaydock-agent.service",
		"1:name=systemd:/system.slice/arcway-agent.service":                "arcway-agent.service",
		"0::/lxc/101/system.slice/relaydock-agent.service\n":               "relaydock-agent.service",
		"2:cpu:/\n1:name=systemd:/user.slice/user-1000.slice/session.scop": "",
	}
	for cgroup, want := range cases {
		if got := webSSHServiceUnitFromCgroup(cgroup); got != want {
			t.Errorf("webSSHServiceUnitFromCgroup(%q) = %q, want %q", cgroup, got, want)
		}
	}
}

func TestProtectDefaultWebSSHConfigTightensRelativeAndStandardPaths(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership checks require root on an isolated Linux test host")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("token: secret\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	protectDefaultWebSSHConfig("config.yaml")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected permissions tightened to 0600, got %04o", info.Mode().Perm())
	}
}

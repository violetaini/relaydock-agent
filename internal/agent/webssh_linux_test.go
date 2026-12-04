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
	defer terminal.Close()
	if err := terminal.Resize(104, 32); err != nil {
		t.Fatal(err)
	}
	input := "printf 'RD%s=' 'UID'; id -u; " +
		"test ! -r /etc/relaydock-agent/config.yaml && printf 'RD%s\\n' 'ISOLATED'; " +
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
	uid, pid := 0, 0
	isolated := false
	var output []string
	for uid == 0 || pid == 0 || !isolated {
		select {
		case line, open := <-lines:
			if !open {
				t.Fatalf("terminal ended before the smoke check completed: %q", output)
			}
			output = append(output, line)
			if _, raw, found := strings.Cut(line, "RDUID="); found {
				uid, _ = strconv.Atoi(strings.TrimSpace(raw))
			}
			if _, raw, found := strings.Cut(line, "RDPID="); found {
				pid, _ = strconv.Atoi(strings.TrimSpace(raw))
			}
			isolated = isolated || strings.Contains(line, "RDISOLATED")
		case <-ctx.Done():
			t.Fatalf("terminal smoke check timed out: %q", output)
		}
	}
	if uid < 61184 || uid > 65519 {
		t.Fatalf("unexpected terminal UID %d", uid)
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

func TestWebSSHDynamicCredentialsFailClosed(t *testing.T) {
	valid := "Uid:\t61184\t61184\t61184\t61184\nGid:\t61184\t61184\t61184\t61184\nGroups:\t61184\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\n"
	if !webSSHDynamicCredentials(valid) {
		t.Fatal("expected dynamic sandbox credentials to pass")
	}
	for _, status := range []string{
		strings.ReplaceAll(valid, "61184", "0"),
		strings.Replace(valid, "61184", "1001", 1),
		strings.Replace(valid, "Groups:\t61184", "Groups:\t61184 27", 1),
		strings.Replace(valid, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		strings.Replace(valid, "0000000000000000", "0000000000000001", 1),
	} {
		if webSSHDynamicCredentials(status) {
			t.Errorf("accepted unsafe status %q", status)
		}
	}
}

func TestWebSSHServiceUnitFromCgroup(t *testing.T) {
	cases := map[string]string{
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

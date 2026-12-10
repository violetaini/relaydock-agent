package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsWebSSHTerminalLifecycle(t *testing.T) {
	shell, reason := windowsWebSSHPowerShell()
	if reason != "" {
		t.Skip(reason)
	}
	terminal, err := startWindowsWebSSHTerminal(shell)
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	if err := terminal.Resize(104, 32); err != nil {
		t.Fatal(err)
	}
	outputChunks := make(chan string, 16)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		defer close(outputChunks)
		buf := make([]byte, 4096)
		for {
			n, err := terminal.Read(buf)
			if n > 0 {
				select {
				case outputChunks <- string(buf[:n]):
				case <-finished:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	pattern := regexp.MustCompile(`RDCHILD=(\d+)`)
	timeout := time.NewTimer(16 * time.Second)
	defer timeout.Stop()
	var child windows.Handle
	var output strings.Builder
	sent := false
	for child == 0 {
		select {
		case chunk, open := <-outputChunks:
			if !open {
				t.Fatalf("PowerShell ended before replying: %q", output.String())
			}
			output.WriteString(chunk)
			if !sent && strings.Contains(output.String(), "> ") {
				command := fmt.Sprintf("$p=Start-Process -FilePath '%s' -ArgumentList '-NoProfile -Command Start-Sleep 60' -WindowStyle Hidden -PassThru; 'RD'+'CHILD='+$p.Id\r", shell)
				if _, err := terminal.Write([]byte(command)); err != nil {
					t.Fatal(err)
				}
				sent = true
			}
			if match := pattern.FindStringSubmatch(output.String()); match != nil {
				pid, _ := strconv.ParseUint(match[1], 10, 32)
				child, err = windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
				if err != nil {
					t.Fatal(err)
				}
			}
		case <-timeout.C:
			t.Fatalf("PowerShell did not reply: %q", output.String())
		}
	}
	defer windows.CloseHandle(child)
	if status, err := windows.WaitForSingleObject(child, 0); err != nil || status != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("child is not running before disconnect: %d, %v", status, err)
	}
	if err := terminal.Close(); err != nil {
		t.Fatal(err)
	}
	if status, err := windows.WaitForSingleObject(child, 5000); err != nil || status != windows.WAIT_OBJECT_0 {
		t.Fatalf("child survived terminal disconnect: %d, %v", status, err)
	}
}

func TestWindowsWebSSHRejectsUntrustedPolicyDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "webssh.yaml"), []byte("webssh_enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if webSSHOperatorEnabled(filepath.Join(dir, "config.yaml")) {
		t.Fatal("a policy in an ordinary user temp directory enabled Windows WebSSH")
	}
}

func TestWindowsWebSSHRequiresExplicitLocalPolicy(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires a Windows administrator to set the owner of an isolated test directory")
	}
	base := t.TempDir()
	descriptor, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatal(err)
	}
	const flags windows.SECURITY_INFORMATION = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	if err := windows.SetNamedSecurityInfo(base, windows.SE_FILE_OBJECT, flags, owner, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(base, "config.yaml")
	if webSSHOperatorEnabled(config) {
		t.Fatal("missing policy enabled a remote Windows shell")
	}
	policy := filepath.Join(base, "webssh.yaml")
	if err := os.WriteFile(policy, []byte("webssh_enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(policy, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !webSSHOperatorEnabled(config) {
		t.Fatal("authorized local policy did not enable the shell")
	}
	if err := os.WriteFile(policy, []byte("webssh_enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if webSSHOperatorEnabled(config) {
		t.Fatal("disabled Windows policy still allows the shell")
	}
}

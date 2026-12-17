package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentUpgradeUsesRunningExecutablePath(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "custom agent")
	staged := filepath.Join(dir, "signed agent")
	if err := os.WriteFile(current, []byte("original"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := installUpgradedExecutable("linux", current, staged); err == nil {
		t.Fatal("missing file accepted")
	}
	if got, _ := os.ReadFile(current); string(got) != "original" {
		t.Fatal("failed install removed original")
	}
	if err := os.WriteFile(staged, []byte("updated"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := installUpgradedExecutable("linux", current, staged); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(current); string(got) != "updated" {
		t.Fatal("incorrect executable")
	}
}

func TestAgentUpgradeProxyAndAsset(t *testing.T) {
	for _, bad := range []string{"http://bad", "https://", "https://user:password@bad", "https://bad/?a", "https://bad/#fragment", "https://bad\nextra"} {
		if normalizePortableProxyBase(bad) != "" {
			t.Errorf("accepted %q", bad)
		}
	}
	t.Setenv("RELAYDOCK_GITHUB_PROXY", "https://gh-proxy.org/")
	asset, err := upgradeAsset("linux", "amd64", false)
	if err != nil || asset != "relaydock-agent-linux-amd64" {
		t.Fatal(asset, err)
	}
	urls := portableUpgradeDownloadURLs(defaultPortableReleaseMirrors(), "v0.4.40", asset)
	if len(urls) != 3 || urls[0] != "https://gh-proxy.org/"+urls[1] || !strings.HasPrefix(urls[1], "https://github.com/") {
		t.Fatal(urls)
	}
	t.Setenv("RELAYDOCK_GITHUB_PROXY", "")
	if got := defaultPortableReleaseMirrors(); len(got) != 3 || !strings.HasPrefix(got[2], "https://gh-proxy.org/") {
		t.Fatal(got)
	}
}

func TestAgentUpgradeRejectsBadSignature(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("untrusted"))
	}))
	defer server.Close()
	var messages []string
	_, err := downloadSignedUpgrade(t.Context(), server.Client(), []string{server.URL + "/agent"}, filepath.Join(t.TempDir(), "stage"), func(msg string) { messages = append(messages, msg) })
	if err == nil || !strings.Contains(strings.Join(messages, "\n"), "Signature verification failed") {
		t.Fatal(messages, err)
	}
}

func TestResolveAgentSelfExecPathStripsDeletedSuffix(t *testing.T) {
	if got := resolveAgentSelfExecPath("/usr/local/bin/relaydock-agent (deleted)"); got != "/usr/local/bin/relaydock-agent" {
		t.Fatalf("resolveAgentSelfExecPath = %q, want %q", got, "/usr/local/bin/relaydock-agent")
	}
	if got := resolveAgentSelfExecPath("/opt/relaydock-agent/bin/relaydock-agent"); got != "/opt/relaydock-agent/bin/relaydock-agent" {
		t.Fatalf("resolveAgentSelfExecPath = %q", got)
	}
}

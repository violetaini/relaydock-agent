package handler

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/violetaini/relaydock-agent/internal/selfupdate"
	"github.com/violetaini/relaydock-agent/internal/util"
)

func TestRegisterChildRoutesDoesNotPanic(t *testing.T) {
	// Must never panic due to duplicate ServeMux pattern registration in standard mode.
	mux := http.NewServeMux()
	mh := NewManageHandler("test-token", "auto", "")
	RegisterChildRoutes(mux, &APIHandler{}, mh, nil, nil)

	// And in portable mode.
	util.EnablePortableAgent()
	muxPortable := http.NewServeMux()
	RegisterChildRoutes(muxPortable, &APIHandler{}, mh, nil, nil)
}

func TestPortableAssetName(t *testing.T) {
	cases := []struct {
		goos   string
		goarch string
		want   string
	}{
		{"windows", "amd64", "relaydock-portable-windows-amd64.exe"},
		{"windows", "arm64", "relaydock-portable-windows-arm64.exe"},
		{"linux", "amd64", "relaydock-portable-linux-amd64"},
		{"linux", "arm64", "relaydock-portable-linux-arm64"},
		{"linux", "arm", "relaydock-portable-linux-armv7"},
		{"linux", "mips", "relaydock-portable-linux-mips"},
		{"linux", "mipsle", "relaydock-portable-linux-mipsle"},
	}
	for _, tc := range cases {
		got, err := portableAssetName(tc.goos, tc.goarch, "")
		if err != nil || got != tc.want {
			t.Fatalf("portableAssetName(%q, %q) = (%q, %v), want %q", tc.goos, tc.goarch, got, err, tc.want)
		}
	}
	if _, err := portableAssetName("darwin", "amd64", ""); err == nil {
		t.Fatal("expected unsupported error for darwin")
	}
}

func TestInstallUpgradedExecutableAndRollback(t *testing.T) {
	dir := t.TempDir()
	selfPath := filepath.Join(dir, "agent.exe")
	stagedPath := filepath.Join(dir, "agent.new")
	if err := os.WriteFile(selfPath, []byte("old-bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedPath, []byte("new-bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := installUpgradedExecutable("windows", selfPath, stagedPath); err != nil {
		t.Fatalf("installUpgradedExecutable windows: %v", err)
	}
	got, _ := os.ReadFile(selfPath)
	old, _ := os.ReadFile(selfPath + ".old")
	if string(got) != "new-bin" || string(old) != "old-bin" {
		t.Fatalf("unexpected swapped files: new=%q old=%q", string(got), string(old))
	}

	// Missing staged binary must restore oldPath back to selfPath on Windows.
	if err := installUpgradedExecutable("windows", selfPath, filepath.Join(dir, "missing.new")); err == nil {
		t.Fatal("expected error when staged file is missing")
	}
	restored, _ := os.ReadFile(selfPath)
	if string(restored) != "new-bin" {
		t.Fatalf("expected rollback to preserve previous binary, got %q", string(restored))
	}
}

func TestPortableUpgradeDownloadVerifyAndFallback(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prevPub := selfupdate.PubKeyB64
	selfupdate.PubKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { selfupdate.PubKeyB64 = prevPub })

	payload := []byte("verified-portable-agent-binary")
	sig := ed25519.Sign(priv, payload)

	badMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "mirror down", http.StatusBadGateway)
	}))
	defer badMirror.Close()

	goodMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sig"):
			_, _ = w.Write(sig)
		default:
			_, _ = w.Write(payload)
		}
	}))
	defer goodMirror.Close()

	workDir := t.TempDir()
	binPath := filepath.Join(workDir, "staged.bin")
	sigPath := filepath.Join(workDir, "staged.bin.sig")

	urls := portableUpgradeDownloadURLs([]string{badMirror.URL, goodMirror.URL}, "v0.4.35", "relaydock-portable-windows-amd64.exe")
	client := goodMirror.Client()
	verified := false
	for _, u := range urls {
		if _, err := downloadPortableFile(t.Context(), client, u, binPath, portableUpgradeMaxBinaryBytes); err != nil {
			continue
		}
		if _, err := downloadPortableFile(t.Context(), client, u+".sig", sigPath, 4096); err != nil {
			continue
		}
		if err := selfupdate.VerifyFile(binPath, sigPath); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		t.Fatal("expected fallback mirror download and Ed25519 verification to succeed")
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != string(payload) {
		t.Fatalf("downloaded binary mismatch: %q", string(got))
	}
}

func TestResolveAgentUpgradeReleaseFromAtomFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<feed><entry><title>v0.4.37</title><id>tag:github.com,2008:Repository/1/v0.4.37</id></entry></feed>`))
	}))
	defer srv.Close()

	tag, err := resolveAgentUpgradeReleaseFromAtom(t.Context(), srv.Client(), srv.URL, "0.4.35")
	if err != nil || tag != "v0.4.37" {
		t.Fatalf("got (%q, %v), want v0.4.37", tag, err)
	}
	if _, err := resolveAgentUpgradeReleaseFromAtom(t.Context(), srv.Client(), srv.URL, "0.4.37"); err == nil {
		t.Fatal("expected refusal when release matches current version")
	}
}

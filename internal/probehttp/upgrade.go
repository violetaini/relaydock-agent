package probehttp

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/violetaini/relaydock-agent/internal/selfupdate"
	"github.com/violetaini/relaydock-agent/internal/util"
	"github.com/violetaini/relaydock-agent/internal/version"
)

const (
	AgentLatestReleaseAPIURL      = "https://api.github.com/repos/violetaini/relaydock-agent/releases/latest"
	AgentUpgradeMetadataTimeout   = 8 * time.Second
	AgentUpgradeMetadataMaxBytes  = 1 << 20
	PortableUpgradeMaxBinaryBytes = 128 << 20
)

func ShouldUsePortableSelfUpgrade() bool {
	return util.IsPortableAgent() || runtime.GOOS == "windows"
}

func NormalizePortableProxyBase(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(trimmed, "#\\ \t\r\n") {
		return ""
	}
	return strings.TrimRight(u.String(), "/")
}

func PortableMetadataMirrors() []string {
	var mirrors []string
	seen := make(map[string]bool)
	add := func(raw string) {
		n := NormalizePortableProxyBase(raw)
		if n != "" && !seen[n] {
			seen[n] = true
			mirrors = append(mirrors, n)
		}
	}
	add(os.Getenv("RELAYDOCK_GITHUB_PROXY"))
	add("https://ghfast.top")
	add("https://gh-proxy.org")
	return mirrors
}

func DefaultAgentUpgradeReleaseResolver(ctx context.Context, currentVersion string) (string, error) {
	client := &http.Client{Timeout: AgentUpgradeMetadataTimeout}
	tag, apiErr := ResolveAgentUpgradeRelease(ctx, client, AgentLatestReleaseAPIURL, currentVersion)
	if apiErr == nil {
		return tag, nil
	}
	for _, mirror := range PortableMetadataMirrors() {
		feedURL := strings.TrimRight(mirror, "/") + "/https://github.com/violetaini/relaydock-agent/releases.atom"
		if fallbackTag, err := ResolveAgentUpgradeReleaseFromAtom(ctx, client, feedURL, currentVersion); err == nil {
			return fallbackTag, nil
		}
	}
	return "", apiErr
}

func ResolveAgentUpgradeRelease(ctx context.Context, client *http.Client, releaseAPIURL, currentVersion string) (string, error) {
	if client == nil {
		return "", fmt.Errorf("release metadata client is unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseAPIURL, nil)
	if err != nil {
		return "", fmt.Errorf("build release metadata request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch release metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("release metadata returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, AgentUpgradeMetadataMaxBytes))
	if err != nil {
		return "", fmt.Errorf("read release metadata: %w", err)
	}
	var release struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return "", fmt.Errorf("parse release metadata: %w", err)
	}
	latestVersion, err := version.NormalizeStable(release.TagName)
	if err != nil {
		return "", fmt.Errorf("invalid release tag: %w", err)
	}
	comparison, err := version.CompareStable(currentVersion, latestVersion)
	if err != nil {
		return "", fmt.Errorf("compare current and release versions: %w", err)
	}
	if comparison >= 0 {
		return "", fmt.Errorf("refusing to replace current version %s with GitHub latest %s: target is not newer", currentVersion, latestVersion)
	}
	return "v" + latestVersion, nil
}

func ResolveAgentUpgradeReleaseFromAtom(ctx context.Context, client *http.Client, feedURL, currentVersion string) (string, error) {
	if client == nil {
		return "", fmt.Errorf("release metadata client is unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return "", fmt.Errorf("build release feed request: %w", err)
	}
	req.Header.Set("Accept", "application/atom+xml, application/xml, text/xml")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch release feed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("release feed returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, AgentUpgradeMetadataMaxBytes))
	if err != nil {
		return "", fmt.Errorf("read release feed: %w", err)
	}
	var feed struct {
		Entries []struct {
			Title string `xml:"title"`
			ID    string `xml:"id"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(body, &feed); err != nil {
		return "", fmt.Errorf("parse release feed: %w", err)
	}
	for _, entry := range feed.Entries {
		candidate := strings.TrimSpace(entry.Title)
		if candidate == "" && strings.Contains(entry.ID, "/") {
			candidate = entry.ID[strings.LastIndex(entry.ID, "/")+1:]
		}
		latestVersion, err := version.NormalizeStable(candidate)
		if err != nil {
			continue
		}
		comparison, err := version.CompareStable(currentVersion, latestVersion)
		if err != nil {
			return "", fmt.Errorf("compare current and release versions: %w", err)
		}
		if comparison >= 0 {
			return "", fmt.Errorf("refusing to replace current version %s with feed latest %s: target is not newer", currentVersion, latestVersion)
		}
		return "v" + latestVersion, nil
	}
	return "", fmt.Errorf("no valid stable release found in feed")
}

func ResolveAgentSelfExecPath(preCapturedPath string) string {
	path := strings.TrimSuffix(strings.TrimSpace(preCapturedPath), " (deleted)")
	if path != "" {
		return path
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		return strings.TrimSuffix(exe, " (deleted)")
	}
	return "/usr/local/bin/relaydock-agent"
}

func PortableAssetName(goos, goarch, procCPUInfo string) (string, error) {
	switch goos {
	case "windows":
		switch goarch {
		case "amd64", "arm64":
			return fmt.Sprintf("relaydock-portable-windows-%s.exe", goarch), nil
		default:
			return "", fmt.Errorf("unsupported Windows architecture: %s", goarch)
		}
	case "linux":
		switch goarch {
		case "amd64", "arm64", "mips", "mipsle":
			return fmt.Sprintf("relaydock-portable-linux-%s", goarch), nil
		case "arm":
			_ = procCPUInfo
			return "relaydock-portable-linux-armv7", nil
		default:
			return "", fmt.Errorf("unsupported Linux architecture: %s", goarch)
		}
	default:
		return "", fmt.Errorf("portable self-upgrade is not supported on %s/%s", goos, goarch)
	}
}

func UpgradeAsset(goos, goarch string, portable bool) (string, error) {
	if portable {
		return PortableAssetName(goos, goarch, "")
	}
	if goos == "linux" && (goarch == "amd64" || goarch == "arm64") {
		return "relaydock-agent-linux-" + goarch, nil
	}
	return "", fmt.Errorf("unsupported Agent platform: %s/%s", goos, goarch)
}

func UpgradeAssetForEdition(goos, goarch string, portable bool, edition string) (string, error) {
	if edition == "lite" {
		if goos == "windows" && (goarch == "amd64" || goarch == "arm64") {
			return fmt.Sprintf("relaydock-probe-windows-%s.exe", goarch), nil
		}
		if goos == "linux" {
			switch goarch {
			case "amd64", "arm64", "mips", "mipsle":
				return fmt.Sprintf("relaydock-probe-linux-%s", goarch), nil
			case "arm":
				return "relaydock-probe-linux-armv7", nil
			}
		}
		return "", fmt.Errorf("unsupported Lite probe platform: %s/%s", goos, goarch)
	}
	return UpgradeAsset(goos, goarch, portable)
}

func PortableUpgradeDownloadURLs(baseURLs []string, releaseTag, asset string) []string {
	urls := make([]string, 0, len(baseURLs))
	seen := make(map[string]bool)
	for _, base := range baseURLs {
		trimmed := strings.TrimRight(strings.TrimSpace(base), "/")
		if trimmed == "" {
			continue
		}
		full := fmt.Sprintf("%s/%s/%s", trimmed, releaseTag, asset)
		if seen[full] {
			continue
		}
		seen[full] = true
		urls = append(urls, full)
	}
	return urls
}

func DefaultPortableReleaseMirrors() []string {
	const directBase = "https://github.com/violetaini/relaydock-agent/releases/download"
	var mirrors []string
	if envProxy := NormalizePortableProxyBase(os.Getenv("RELAYDOCK_GITHUB_PROXY")); envProxy != "" {
		mirrors = append(mirrors, envProxy+"/"+directBase)
	}
	mirrors = append(mirrors,
		directBase,
		"https://ghfast.top/"+directBase,
		"https://gh-proxy.org/"+directBase,
	)
	return mirrors
}

type upgradeProgressWriter struct {
	received, total int64
	last            time.Time
	emit            func(string)
}

func (w *upgradeProgressWriter) Write(p []byte) (int, error) {
	w.received += int64(len(p))
	if time.Since(w.last) >= time.Second || w.received == w.total {
		w.emit(fmt.Sprintf("Download progress: %d/%d bytes", w.received, w.total))
		w.last = time.Now()
	}
	return len(p), nil
}

func downloadUpgradeFile(ctx context.Context, client *http.Client, fileURL, dstPath string, maxBytes int64, emit func(string)) (int64, error) {
	budget := 90 * time.Second
	if strings.HasSuffix(fileURL, ".sig") {
		budget = 12 * time.Second
	} else if strings.HasPrefix(fileURL, "https://github.com/") {
		budget = 40 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fileURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0700)
	if err != nil {
		return 0, err
	}
	var dst io.Writer = out
	if emit != nil {
		dst = io.MultiWriter(out, &upgradeProgressWriter{total: resp.ContentLength, emit: emit})
	}
	n, copyErr := io.Copy(dst, io.LimitReader(resp.Body, maxBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return 0, closeErr
	}
	if n > maxBytes {
		_ = os.Remove(dstPath)
		return 0, fmt.Errorf("file exceeded max size (%d bytes)", maxBytes)
	}
	return n, nil
}

func copyFileAtomicTarget(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	return nil
}

func ChoosePortableStagingDir(workDir string, existingSize int64) string {
	freeWork, ok := AvailableBytesAt(workDir)
	if !ok || existingSize <= 0 || freeWork >= uint64(existingSize)+16*(1<<20) {
		return workDir
	}
	tempDir := os.TempDir()
	if tempDir != "" && tempDir != workDir {
		if freeTmp, okTmp := AvailableBytesAt(tempDir); okTmp && freeTmp > freeWork {
			return tempDir
		}
	}
	return workDir
}

func InstallUpgradedExecutable(goos, selfPath, stagedPath string) error {
	if goos == "windows" {
		oldPath := selfPath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(selfPath, oldPath); err != nil {
			return fmt.Errorf("stage running Windows executable: %w", err)
		}
		if err := os.Rename(stagedPath, selfPath); err != nil {
			_ = os.Rename(oldPath, selfPath)
			return fmt.Errorf("replace Windows executable: %w", err)
		}
		return nil
	}
	if err := os.Chmod(stagedPath, 0755); err != nil {
		return fmt.Errorf("chmod staged executable: %w", err)
	}
	if err := os.Rename(stagedPath, selfPath); err == nil {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(selfPath), ".relaydock-agent.new.*")
	if err != nil {
		return fmt.Errorf("stage local executable: %w", err)
	}
	localTmp := f.Name()
	defer os.Remove(localTmp)
	if err := f.Close(); err != nil {
		return err
	}
	if err := copyFileAtomicTarget(stagedPath, localTmp); err != nil {
		return fmt.Errorf("stage cross-filesystem executable: %w", err)
	}
	if err := os.Chmod(localTmp, 0755); err != nil {
		return fmt.Errorf("chmod staged executable: %w", err)
	}
	if err := os.Rename(localTmp, selfPath); err != nil {
		return fmt.Errorf("replace executable: %w", err)
	}
	return nil
}

func DownloadSignedUpgrade(ctx context.Context, client *http.Client, urls []string, tmpBinPath string, emit func(string)) (int64, error) {
	tmpSigPath := tmpBinPath + ".sig"
	defer os.Remove(tmpSigPath)
	for i, binURL := range urls {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		attempt := 90 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			available := time.Until(deadline) - time.Duration(len(urls)-1-i)*55*time.Second
			attempt = min(attempt, max(available, 15*time.Second))
		}
		origin, parseErr := url.Parse(binURL)
		if parseErr != nil || origin.Host == "" {
			continue
		}
		emit("Downloading from " + origin.Scheme + "://" + origin.Host + " ...")
		mirrorCtx, cancel := context.WithTimeout(ctx, attempt)
		size, err := downloadUpgradeFile(mirrorCtx, client, binURL, tmpBinPath, PortableUpgradeMaxBinaryBytes, emit)
		if err == nil {
			_, err = downloadUpgradeFile(mirrorCtx, client, binURL+".sig", tmpSigPath, 4096, nil)
		}
		cancel()
		if err != nil {
			if e, ok := err.(*url.Error); ok {
				err = e.Err
			}
			emit(fmt.Sprintf("Mirror download failed (%v)", err))
			continue
		}
		emit("Verifying signature ...")
		if err := selfupdate.VerifyFile(tmpBinPath, tmpSigPath); err != nil {
			emit(fmt.Sprintf("Signature verification failed (%v)", err))
			continue
		}
		return size, nil
	}
	return 0, fmt.Errorf("All mirrors failed to provide a verified upgrade binary")
}

func HandleAgentUpgradeStream(w http.ResponseWriter, r *http.Request, token string, resolver func(context.Context, string) (string, error)) {
	if r.Method != http.MethodPost {
		WriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !AuthenticateBearer(r, token) {
		WriteError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if resolver == nil {
		resolver = DefaultAgentUpgradeReleaseResolver
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute+30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	releaseTag, err := resolver(ctx, version.Version)
	if err != nil {
		log.Printf("[Manage] Refusing Agent upgrade: %v", err)
		WriteError(w, http.StatusConflict, "Refusing Agent upgrade: "+err.Error())
		return
	}
	log.Printf("[Manage] Starting Agent upgrade (stream) to %s...", releaseTag)
	StreamSignedUpgrade(w, r, releaseTag)
}

func StreamSignedUpgrade(w http.ResponseWriter, r *http.Request, releaseTag string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, ok := w.(http.Flusher)
	if !ok {
		WriteError(w, http.StatusInternalServerError, "Streaming not supported")
		return
	}

	emit := func(line string) {
		SSEEvent(w, flusher, map[string]string{"type": "output", "data": line + "\n"})
	}
	fail := func(msg string) {
		emit("ERROR: " + msg)
		SSEEvent(w, flusher, map[string]interface{}{"type": "complete", "success": false, "message": msg})
	}

	emit("RelayDock Agent Upgrade " + releaseTag)
	portable := ShouldUsePortableSelfUpgrade()
	asset, err := UpgradeAssetForEdition(runtime.GOOS, runtime.GOARCH, portable, version.Edition)
	if err != nil {
		fail(err.Error())
		return
	}

	rawSelfPath, err := os.Executable()
	if err != nil {
		fail("Cannot locate running Agent executable: " + err.Error())
		return
	}
	selfPath := ResolveAgentSelfExecPath(rawSelfPath)
	workDir := filepath.Dir(selfPath)
	var selfSize int64
	if st, statErr := os.Stat(selfPath); statErr == nil {
		selfSize = st.Size()
	}
	stageDir := workDir
	if portable {
		stageDir = ChoosePortableStagingDir(workDir, selfSize)
	}
	tmpBin, err := os.CreateTemp(stageDir, ".relaydock-upgrade-*.bin")
	if portable && err != nil && stageDir != os.TempDir() {
		stageDir = os.TempDir()
		tmpBin, err = os.CreateTemp(stageDir, ".relaydock-upgrade-*.bin")
	}
	if err != nil {
		fail("Cannot allocate staging file in " + stageDir + ": " + err.Error())
		return
	}
	tmpBinPath := tmpBin.Name()
	_ = tmpBin.Close()
	defer os.Remove(tmpBinPath)
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 8 * time.Second}
	transport.DialContext = (&net.Dialer{Timeout: 8 * time.Second}).DialContext
	transport.ResponseHeaderTimeout = 10 * time.Second
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 10 {
			return fmt.Errorf("unsafe or excessive upgrade redirects")
		}
		return nil
	}}
	urls := PortableUpgradeDownloadURLs(DefaultPortableReleaseMirrors(), releaseTag, asset)
	downloadedSize, err := DownloadSignedUpgrade(r.Context(), client, urls, tmpBinPath, emit)
	if err != nil {
		fail(err.Error())
		return
	}
	emit(fmt.Sprintf("Download complete, binary size: %.1f MB", float64(downloadedSize)/(1024*1024)))
	emit("Signature OK.")

	if !portable {
		if err := os.Chmod(tmpBinPath, 0700); err != nil {
			fail(err.Error())
			return
		}
		checkCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		reported, checkErr := exec.CommandContext(checkCtx, tmpBinPath, "__version").Output()
		cancel()
		if checkErr != nil || "v"+strings.TrimPrefix(strings.TrimSpace(string(reported)), "v") != releaseTag {
			fail("Signed Agent version does not match " + releaseTag)
			return
		}
	}
	if r.Context().Err() != nil {
		fail("Agent upgrade cancelled")
		return
	}
	if err := InstallUpgradedExecutable(runtime.GOOS, selfPath, tmpBinPath); err != nil {
		fail(err.Error())
		return
	}
	emit("Binary replaced; agent will restart with new version.")
	SSEEvent(w, flusher, map[string]interface{}{
		"type":    "complete",
		"success": true,
		"message": "Agent upgraded, restarting...",
	})

	go func(preCapturedSelfPath string) {
		time.Sleep(500 * time.Millisecond)
		binPath := ResolveAgentSelfExecPath(preCapturedSelfPath)
		if runtime.GOOS == "windows" {
			log.Printf("[Manage] Portable Windows upgrade complete; spawning detached restart for %s", binPath)
			if spawnErr := util.SpawnDetachedWindowsRestart(binPath, os.Args[1:]); spawnErr != nil {
				log.Printf("[Manage] Spawn detached Windows restart failed: %v", spawnErr)
			}
			time.Sleep(250 * time.Millisecond)
			os.Exit(0)
		}
		log.Printf("[Manage] Self-exec %s after upgrade", binPath)
		if execErr := util.ReplaceCurrentProcess(binPath, os.Args, os.Environ()); execErr != nil {
			log.Printf("[Manage] Self-exec failed: %v; exiting for supervisor restart", execErr)
			os.Exit(0)
		}
		os.Exit(0)
	}(selfPath)
}

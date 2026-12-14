package handler

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/violetaini/relaydock-agent/internal/selfupdate"
	"github.com/violetaini/relaydock-agent/internal/util"
)

const portableUpgradeMaxBinaryBytes = 128 << 20

func shouldUsePortableSelfUpgrade() bool {
	return util.IsPortableAgent() || runtime.GOOS == "windows"
}

func portableAssetName(goos, goarch, procCPUInfo string) (string, error) {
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

func portableUpgradeDownloadURLs(baseURLs []string, releaseTag, asset string) []string {
	urls := make([]string, 0, len(baseURLs))
	for _, base := range baseURLs {
		trimmed := strings.TrimRight(strings.TrimSpace(base), "/")
		if trimmed == "" {
			continue
		}
		urls = append(urls, fmt.Sprintf("%s/%s/%s", trimmed, releaseTag, asset))
	}
	return urls
}

func defaultPortableReleaseMirrors() []string {
	return []string{
		"https://github.com/violetaini/relaydock-agent/releases/download",
		"https://ghfast.top/https://github.com/violetaini/relaydock-agent/releases/download",
	}
}

func downloadPortableFile(ctx context.Context, client *http.Client, fileURL, dstPath string, maxBytes int64) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL, nil)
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
	n, copyErr := io.Copy(out, io.LimitReader(resp.Body, maxBytes+1))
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

func installUpgradedExecutable(goos, selfPath, stagedPath string) error {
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
	if err := os.Rename(stagedPath, selfPath); err != nil {
		return fmt.Errorf("replace executable: %w", err)
	}
	return nil
}

func (h *ManageHandler) handlePortableAgentUpgradeStream(w http.ResponseWriter, r *http.Request, releaseTag string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "Streaming not supported")
		return
	}

	emit := func(line string) {
		sseEvent(w, flusher, map[string]string{"type": "output", "data": line + "\n"})
	}
	fail := func(msg string) {
		emit("ERROR: " + msg)
		sseEvent(w, flusher, map[string]interface{}{"type": "complete", "success": false, "message": msg})
	}

	emit("==========================================")
	emit("  RelayDock Portable Agent Upgrade")
	emit("==========================================")

	asset, err := portableAssetName(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		fail(err.Error())
		return
	}

	rawSelfPath, err := os.Executable()
	if err != nil {
		fail("Cannot locate running Agent executable: " + err.Error())
		return
	}
	selfPath := resolveAgentSelfExecPath(rawSelfPath)
	workDir := filepath.Dir(selfPath)
	tmpBin, err := os.CreateTemp(workDir, ".relaydock-upgrade-*.bin")
	if err != nil {
		fail("Cannot allocate staging file in " + workDir + ": " + err.Error())
		return
	}
	tmpBinPath := tmpBin.Name()
	_ = tmpBin.Close()
	tmpSigPath := tmpBinPath + ".sig"
	defer func() {
		_ = os.Remove(tmpBinPath)
		_ = os.Remove(tmpSigPath)
	}()

	upgradeCtx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	client := &http.Client{
		Timeout: 180 * time.Second,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		},
	}

	var downloadedSize int64
	downloadOK := false
	for _, binURL := range portableUpgradeDownloadURLs(defaultPortableReleaseMirrors(), releaseTag, asset) {
		emit("Downloading from " + binURL + " ...")
		size, binErr := downloadPortableFile(upgradeCtx, client, binURL, tmpBinPath, portableUpgradeMaxBinaryBytes)
		if binErr != nil {
			emit(fmt.Sprintf("  -> mirror failed (%v), trying next...", binErr))
			continue
		}
		if _, sigErr := downloadPortableFile(upgradeCtx, client, binURL+".sig", tmpSigPath, 4096); sigErr != nil {
			emit(fmt.Sprintf("  -> signature download failed (%v), trying next...", sigErr))
			continue
		}
		emit("Verifying signature ...")
		if verifyErr := selfupdate.VerifyFile(tmpBinPath, tmpSigPath); verifyErr != nil {
			emit(fmt.Sprintf("  -> signature verification failed (%v), trying next...", verifyErr))
			continue
		}
		downloadedSize = size
		downloadOK = true
		break
	}
	if !downloadOK {
		fail("All mirrors failed to provide a verified upgrade binary")
		return
	}

	emit(fmt.Sprintf("Download complete, binary size: %.1f MB", float64(downloadedSize)/(1024*1024)))
	emit("Signature OK.")

	if err := installUpgradedExecutable(runtime.GOOS, selfPath, tmpBinPath); err != nil {
		fail(err.Error())
		return
	}
	emit("Binary replaced; agent will restart with new version.")
	sseEvent(w, flusher, map[string]interface{}{
		"type":    "complete",
		"success": true,
		"message": "Agent upgraded, restarting...",
	})

	go func(preCapturedSelfPath string) {
		time.Sleep(500 * time.Millisecond)
		binPath := resolveAgentSelfExecPath(preCapturedSelfPath)
		if runtime.GOOS == "windows" {
			log.Printf("[Manage] Portable Windows upgrade complete; spawning detached restart for %s", binPath)
			if spawnErr := util.SpawnDetachedWindowsRestart(binPath, os.Args[1:]); spawnErr != nil {
				log.Printf("[Manage] Spawn detached Windows restart failed: %v", spawnErr)
			}
			time.Sleep(250 * time.Millisecond)
			os.Exit(0)
		}
		log.Printf("[Manage] Self-exec %s after portable upgrade", binPath)
		if execErr := util.ReplaceCurrentProcess(binPath, os.Args, os.Environ()); execErr != nil {
			log.Printf("[Manage] Self-exec failed: %v; exiting for supervisor restart", execErr)
			os.Exit(0)
		}
		os.Exit(0)
	}(selfPath)
}

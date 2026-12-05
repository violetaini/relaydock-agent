//go:build linux

package agent

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/violetaini/relaydock-agent/internal/constants"
	"github.com/violetaini/relaydock-agent/internal/securechan"
)

const probeSwitchUnit = "relaydock-probe-switch.service"

func canonicalProbeSwitchConfigPath(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return ""
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return filepath.Clean(trimmed)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(abs)
}

func probeSwitchTargets(xrayMode string) (unit, configPath string, ok bool) {
	switch xrayMode {
	case "probe":
		return "relaydock-probe.service", "/opt/relaydock-probe/config.yaml", true
	case "embedded":
		return "relaydock-agent.service", "/etc/relaydock-agent/config.yaml", true
	default:
		return "", "", false
	}
}

func (c *Client) probeSwitchAvailable() bool {
	ready, _ := c.probeSwitchDiagnostic()
	return ready
}

func (c *Client) probeSwitchDiagnostic() (bool, string) {
	if os.Geteuid() != 0 {
		return false, "not_root"
	}
	if c.masterPubKey == nil {
		return false, "master_public_key_missing"
	}
	if _, ok := webSSHURL(c.config.MasterURL); !ok {
		return false, "master_url_not_https"
	}
	unit, configPath, ok := probeSwitchTargets(c.config.XrayMode)
	if !ok {
		return false, "unsupported_xray_mode"
	}
	if c.config.ConnectionMode != string(ModeWebSocket) &&
		!(c.config.ConnectionMode == constants.ConnectionModeAuto && c.GetCurrentMode() == ModeWebSocket) {
		return false, "connection_mode_not_websocket"
	}
	if canonicalProbeSwitchConfigPath(c.configPath) != canonicalProbeSwitchConfigPath(configPath) {
		return false, "config_path_mismatch"
	}
	if st, err := os.Stat("/run/systemd/system"); err != nil || !st.IsDir() {
		return false, "systemd_not_running"
	}
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return false, "systemd_unit_unknown"
	}
	if actual := webSSHServiceUnitFromCgroup(string(group)); actual != unit {
		if actual != "" {
			return false, "service_unit_mismatch:" + actual
		}
		return false, "systemd_unit_mismatch"
	}
	if resolveTrustedExecutable("/usr/bin/systemd-run", "/bin/systemd-run") == "" {
		return false, "missing_systemd_run"
	}
	if resolveTrustedExecutable("/usr/bin/bash", "/bin/bash") == "" {
		return false, "missing_bash"
	}
	return true, ""
}

func (c *Client) dispatchProbeSwitch(ctx context.Context, payload json.RawMessage) {
	var request struct {
		Ticket string `json:"ticket"`
	}
	if json.Unmarshal(payload, &request) != nil || len(request.Ticket) != 64 || !c.probeSwitchAvailable() {
		return
	}
	if _, err := hex.DecodeString(request.Ticket); err != nil {
		return
	}
	if err := c.launchProbeSwitch(ctx, request.Ticket); err != nil {
		log.Printf("[Agent] Probe switch could not start: %v", err)
		reportCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_, _ = c.probeSwitchRequest(reportCtx, http.MethodPost, "/api/remote/probe-switch/result", request.Ticket)
	}
}

func (c *Client) probeSwitchRequest(ctx context.Context, method, path, ticket string) ([]byte, error) {
	url := strings.TrimRight(c.config.MasterURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+ticket)
	if method == http.MethodPost {
		req.Header.Set("X-RelayDock-Switch-Result", "failed")
	}
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("panel returned HTTP %d", response.StatusCode)
	}
	if method == http.MethodPost {
		return nil, nil
	}

	const limit = 2 << 20
	script, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(script) == 0 || len(script) > limit {
		return nil, fmt.Errorf("invalid installer size or response")
	}
	signature, err := base64.StdEncoding.DecodeString(response.Header.Get("X-RelayDock-Switch-Signature"))
	if err != nil || !securechan.Verify(c.masterPubKey, script, signature) {
		return nil, fmt.Errorf("invalid probe switch signature")
	}
	return script, nil
}

func (c *Client) launchProbeSwitch(ctx context.Context, ticket string) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	script, err := c.probeSwitchRequest(ctx, http.MethodGet, "/api/remote/probe-switch/script", ticket)
	if err != nil {
		return err
	}
	stage, err := os.CreateTemp(filepath.Dir(c.configPath), ".probe-switch-*.sh")
	if err != nil {
		return err
	}
	started := false
	defer func() {
		_ = stage.Close()
		if !started {
			_ = os.Remove(stage.Name())
		}
	}()
	if _, err := stage.Write(script); err != nil {
		return err
	}
	if err := stage.Close(); err != nil {
		return err
	}
	systemdRun := resolveTrustedExecutable("/usr/bin/systemd-run", "/bin/systemd-run")
	bash := resolveTrustedExecutable("/usr/bin/bash", "/bin/bash")
	if systemdRun == "" || bash == "" {
		return fmt.Errorf("systemd-run or Bash is unavailable")
	}
	command := exec.CommandContext(ctx, systemdRun, "--quiet", "--collect", "--no-block",
		"--service-type=exec", "--unit="+probeSwitchUnit, "--property=RuntimeMaxSec=10min", "--property=TimeoutStopSec=90s",
		"--", bash, stage.Name())
	if err := command.Run(); err != nil {
		return fmt.Errorf("start probe switch service: %w", err)
	}
	started = true
	return nil
}

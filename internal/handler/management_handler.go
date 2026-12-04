package handler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/violetaini/relaydock-agent/internal/constants"
	"github.com/violetaini/relaydock-agent/internal/discovery"
	"github.com/violetaini/relaydock-agent/internal/embedded"
	"github.com/violetaini/relaydock-agent/internal/limiter"
	"github.com/violetaini/relaydock-agent/internal/util"
	"github.com/violetaini/relaydock-agent/internal/version"
	"github.com/violetaini/relaydock-agent/internal/xrayctl"
	"github.com/violetaini/relaydock-agent/internal/xrpc"

	"github.com/xtls/xray-core/app/proxyman/command"
	routercommand "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var nginxInstalling atomic.Bool

const (
	agentLatestReleaseAPIURL     = "https://api.github.com/repos/violetaini/relaydock-agent/releases/latest"
	agentUpgradeMetadataTimeout  = 15 * time.Second
	agentUpgradeMetadataMaxBytes = 1 << 20
	maxXrayInstallRequestBytes   = 4096
	xrayInstallScript            = `set -euo pipefail
installer_path="$(mktemp)"
cleanup() {
    rm -f "$installer_path"
}
trap cleanup EXIT
curl -fsSL https://raw.githubusercontent.com/XTLS/Xray-install/main/install-release.sh -o "$installer_path"
sed -i 's|XTLS/Xray-core|chitanda-project/chitanda|g' "$installer_path"
if [ -n "${XRAY_TARGET_VERSION:-}" ]; then
    bash "$installer_path" install --version "$XRAY_TARGET_VERSION" --force
else
    bash "$installer_path" install
fi`
)

var xrayReleaseVersionPattern = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

type xrayInstallRequest struct {
	Version string `json:"version"`
}

func normalizeXrayReleaseVersion(raw string) (string, error) {
	version := strings.TrimSpace(raw)
	if version == "" {
		return "", nil
	}
	if !xrayReleaseVersionPattern.MatchString(version) {
		return "", fmt.Errorf("invalid Xray version %q: expected vN.N.N", raw)
	}
	if version[0] != 'v' {
		version = "v" + version
	}
	return version, nil
}

func decodeXrayInstallRequest(body io.Reader) (string, error) {
	if body == nil {
		return "", nil
	}
	data, err := io.ReadAll(io.LimitReader(body, maxXrayInstallRequestBytes+1))
	if err != nil {
		return "", fmt.Errorf("read request body: %w", err)
	}
	if len(data) > maxXrayInstallRequestBytes {
		return "", fmt.Errorf("request body exceeds %d bytes", maxXrayInstallRequestBytes)
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return "", nil
	}
	if bytes.Equal(data, []byte("null")) {
		return "", fmt.Errorf("request body must be a JSON object")
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var request xrayInstallRequest
	if err := decoder.Decode(&request); err != nil {
		return "", fmt.Errorf("invalid request body: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return "", fmt.Errorf("invalid request body: trailing JSON content")
	}
	return normalizeXrayReleaseVersion(request.Version)
}

func newXrayInstallCommand(ctx context.Context, version string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "bash", "-c", xrayInstallScript)
	environment := os.Environ()
	filteredEnvironment := make([]string, 0, len(environment)+1)
	for _, value := range environment {
		if strings.HasPrefix(value, "XRAY_TARGET_VERSION=") {
			continue
		}
		filteredEnvironment = append(filteredEnvironment, value)
	}
	cmd.Env = append(filteredEnvironment, "XRAY_TARGET_VERSION="+version)
	return cmd
}

// ManageHandler 处理子端管理接口请求。
type ManageHandler struct {
	tokenMu             sync.RWMutex
	configToken         string
	configPath          string
	masterURLMu         sync.RWMutex
	masterURL           string
	restartMethod       string
	restartCommand      string
	xrayMode            string
	nginxModeMu         sync.RWMutex
	nginxMode           string
	embeddedXray        *embedded.EmbeddedXray
	embeddedMu          sync.Mutex
	onEmbeddedXrayStart func(*embedded.EmbeddedXray)
	// inboundsMu 串行化所有 manageInbound 操作(包括新的 add-client/remove-client),
	// 防止主控并发绑多个用户时:1) 配置文件 read-modify-write 撕裂;
	// 2) 主控旧 GET→remove+add 路径下相互覆盖丢 client。
	// 配置文件只有一份,锁不需要 per-inbound 粒度,直接 handler 全局即可。
	inboundsMu sync.Mutex
	// xrayAuthorized controls only the RelayDock-owned inbounds. It must never
	// be implemented by stopping a whole external Xray process: that process may
	// also serve user-managed inbounds which RelayDock does not own.
	xrayAuthorized         bool
	xrayAuthorizationKnown bool
	// The following hooks keep the authorization transition testable without a
	// live Xray gRPC endpoint. Production leaves them nil.
	xrayAuthorizationInboundResolver func() ([]managedInboundDefinition, error)
	xrayAuthorizationRuntimeApply    func(context.Context, bool, []managedInboundDefinition) error
	xrayStatusResolver               func() *ServiceStatus
	// certDeployMu serializes certificate pair replacement and service reloads.
	// Without it, concurrent renewals targeting the same files could snapshot
	// and roll back each other's certificate/key pair.
	certDeployMu sync.Mutex
	// logPath 是 agent 自身日志文件路径(lumberjack),由 main.go 注入。HandleGetLogs 读它。
	logPath string
	// xrayAccessLogPath 是内嵌 xray 的 access log 文件(见 config.XrayAccessLogPathFor)。
	// 内嵌模式下 service=xray 读它,而不是查 journalctl -u xray(那个 unit 不存在)。
	xrayAccessLogPath                 string
	inboundMutationFencePath          string
	inboundMutationFenceLegacyPaths   []string
	inboundMutationFencesLoaded       bool
	inboundMutationRecoveryReady      bool
	inboundMutationFences             map[string]inboundMutationFenceState
	inboundMutationRuntimeConverge    func() error
	inboundMutationRuntimeApply       func(context.Context, string, map[string]interface{}, bool) error
	inboundMutationConfigPathResolver func() string
	inboundClientRuntimeReplace       func(context.Context, string, map[string]interface{}) error
	inboundFirewallSync               func(context.Context) error
	agentUninstallV2Supported         func() bool
	// agentUpgradeReleaseResolver resolves a signed GitHub release before an
	// upgrade begins. It is injectable so the refusal path stays testable
	// without spawning the replacement script.
	agentUpgradeReleaseResolver func(context.Context, string) (string, error)
	externalXrayLookPath        func(string) (string, error)
	listenPort                  int
	portAvailabilityProbe       func(port int, networks []string) (bool, string, string)
	xrayRunningProbe            func() bool
	webSSHAllowed               func() bool
}

// SetLogPath 注入 agent 自身日志文件路径,供 HandleGetLogs 读取。
func (h *ManageHandler) SetLogPath(p string) { h.logPath = p }

// SetToken updates the expected Bearer token at runtime when master rotates it.
func (h *ManageHandler) SetToken(token string) {
	h.tokenMu.Lock()
	h.configToken = token
	h.tokenMu.Unlock()
}

func (h *ManageHandler) currentToken() string {
	h.tokenMu.RLock()
	tok := h.configToken
	h.tokenMu.RUnlock()
	return tok
}

// SetXrayAccessLogPath 注入内嵌 xray 的 access log 文件路径。
func (h *ManageHandler) SetXrayAccessLogPath(p string) { h.xrayAccessLogPath = p }

// SetListenPort records the resolved agent HTTP listener port for port conflict checks.
func (h *ManageHandler) SetListenPort(port int) { h.listenPort = port }

// 创建管理处理器。
func NewManageHandler(configToken, restartMethod, restartCommand string) *ManageHandler {
	return &ManageHandler{
		configToken:                 configToken,
		nginxMode:                   constants.NginxModeManaged,
		restartMethod:               restartMethod,
		restartCommand:              restartCommand,
		xrayAuthorized:              true,
		xrayAuthorizationKnown:      true,
		inboundMutationFences:       make(map[string]inboundMutationFenceState),
		inboundFirewallSync:         syncArcwayInboundFirewall,
		agentUninstallV2Supported:   util.SupportsAgentUninstallV2,
		agentUpgradeReleaseResolver: defaultAgentUpgradeReleaseResolver,
		externalXrayLookPath:        exec.LookPath,
	}
}

// SetConfigPath 设置 agent 配置文件路径，用于运行时修改配置。
func (h *ManageHandler) SetConfigPath(path string) {
	h.configPath = path
	h.setInboundMutationFenceAgentConfigPath(path)
}

// SetMasterURL updates the trusted control-plane origin used to validate
// security-sensitive callback URLs.
func (h *ManageHandler) SetMasterURL(masterURL string) {
	h.masterURLMu.Lock()
	h.masterURL = strings.TrimSpace(masterURL)
	h.masterURLMu.Unlock()
}

func (h *ManageHandler) currentMasterURL() string {
	h.masterURLMu.RLock()
	defer h.masterURLMu.RUnlock()
	return h.masterURL
}

// SetXrayMode 设置 Xray 运行模式（embedded/external）。
func (h *ManageHandler) SetXrayMode(mode string) {
	h.xrayMode = mode
}

// SetInitialXrayAuthorization makes the persisted control-plane decision
// visible before embedded Xray first loads its configuration. In particular,
// an Agent restarted while unauthorized must build the embedded core without
// any fenced RelayDock inbound, rather than briefly removing it afterwards.
func (h *ManageHandler) SetInitialXrayAuthorization(authorized bool) {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	h.xrayAuthorized = authorized
	h.xrayAuthorizationKnown = true
}

// SetNginxMode switches the ownership boundary used by Nginx management APIs.
func (h *ManageHandler) SetNginxMode(mode string) {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	h.setNginxModeLocked(mode)
}

func (h *ManageHandler) setNginxModeLocked(mode string) {
	normalized, err := normalizeNginxMode(mode)
	if err != nil {
		log.Printf("[Manage] Ignoring invalid nginx mode %q: %v", mode, err)
		return
	}
	h.nginxModeMu.Lock()
	h.nginxMode = normalized
	h.nginxModeMu.Unlock()
}

func (h *ManageHandler) currentNginxMode() string {
	h.nginxModeMu.RLock()
	defer h.nginxModeMu.RUnlock()
	if h.nginxMode == "" {
		return constants.NginxModeManaged
	}
	return h.nginxMode
}

func (h *ManageHandler) reusesExistingNginx() bool {
	return h.currentNginxMode() == constants.NginxModeReuseExisting
}

func (h *ManageHandler) rejectExternalNginxMutation(w http.ResponseWriter) bool {
	if !h.reusesExistingNginx() {
		return false
	}
	writeError(w, http.StatusConflict, "nginx is externally owned (reuse_existing); this operation is disabled")
	return true
}

// OnEmbeddedXrayStart 注册 embedded xray 延迟启动后的回调。
func (h *ManageHandler) OnEmbeddedXrayStart(fn func(*embedded.EmbeddedXray)) {
	h.onEmbeddedXrayStart = fn
}

// SetEmbeddedXray 设置嵌入模式的 Xray 实例。
func (h *ManageHandler) SetEmbeddedXray(ex *embedded.EmbeddedXray) {
	h.embeddedXray = ex
}

// GetEmbeddedXray 返回当前嵌入 Xray 实例。
func (h *ManageHandler) GetEmbeddedXray() *embedded.EmbeddedXray {
	return h.embeddedXray
}

// RestartXray 使用配置的重启方式重启 xray。
func (h *ManageHandler) RestartXray() error {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.restartXrayLocked(); err != nil {
		return err
	}
	if !h.xrayAuthorizedLocked() {
		return nil
	}
	return h.completeInboundMutationRecoveryAfterRuntimeStartLocked()
}

// ReloadRunningXrayForCertificate reloads a certificate into an already
// running Xray process. A certificate deployment must never turn an
// intentionally stopped Xray into a start request: the new certificate stays
// on disk and is picked up when the operator explicitly starts Xray later.
func (h *ManageHandler) ReloadRunningXrayForCertificate() error {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()

	status := h.currentXrayStatusLocked()
	if status == nil || !status.Running {
		log.Printf("[Manage] Xray is stopped; certificate reload deferred")
		return nil
	}
	if err := h.restartXrayLocked(); err != nil {
		return err
	}
	if !h.xrayAuthorizedLocked() {
		return nil
	}
	return h.completeInboundMutationRecoveryAfterRuntimeStartLocked()
}

// restartXrayLocked restarts Xray while the caller holds inboundsMu.
func (h *ManageHandler) restartXrayLocked() error {
	var err error
	if h.xrayMode == "embedded" {
		h.embeddedMu.Lock()
		if h.embeddedXray != nil {
			if err = h.configureEmbeddedXrayForStartLocked(h.embeddedXray); err == nil {
				err = h.restartEmbeddedXray()
			}
		} else {
			err = h.lazyStartEmbeddedXray()
		}
		h.embeddedMu.Unlock()
	} else {
		err = xrayctl.RestartXray(h.restartMethod, h.restartCommand)
	}
	if err != nil {
		return err
	}
	// A manual/config-triggered restart must not accidentally resurrect a
	// RelayDock inbound while its panel-managed authorization is disabled. The runtime
	// reconciliation removes only fenced RelayDock tags; external inbounds stay
	// untouched.
	if !h.xrayAuthorizedLocked() {
		if authErr := h.reapplyUnauthorizedInboundRemovalAfterRuntimeStartLocked(); authErr != nil {
			log.Printf("[Manage] Xray restarted while unauthorized; managed inbound disable deferred: %v", authErr)
		}
	}
	return nil
}

// StopXray 停止 xray:tunnel 模式先恢复 nginx 443 fallback 再停,让 nginx 接管 443。
// 与 HandleServiceControl 的 stop 分支同源逻辑。面板托管入站授权切换不调用此方法。
func (h *ManageHandler) StopXray() {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	h.stopXrayLocked()
}

func (h *ManageHandler) stopXrayLocked() {
	if h.configNeedsPort443() && !h.reusesExistingNginx() {
		h.deployFallback443()
		h.reloadNginx()
	}
	if h.embeddedXray != nil {
		h.embeddedXray.Stop()
	} else {
		exec.Command("systemctl", "stop", "xray").Run()
	}
}

// StartXray 启动 xray:tunnel 模式先移除 nginx 443 fallback 释放端口再启,失败则回滚 fallback。
// 与 HandleServiceControl 的 start 分支同源逻辑。面板托管入站授权切换不调用此方法。
func (h *ManageHandler) StartXray() error {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.startXrayLocked(); err != nil {
		return err
	}
	if !h.xrayAuthorizedLocked() {
		return nil
	}
	return h.completeInboundMutationRecoveryAfterRuntimeStartLocked()
}

func (h *ManageHandler) startXrayLocked() error {
	if h.configNeedsPort443() && !h.reusesExistingNginx() {
		h.removeFallback443()
		h.reloadNginx()
		time.Sleep(300 * time.Millisecond)
	}
	if err := h.restartXrayLocked(); err != nil {
		if h.configNeedsPort443() && !h.reusesExistingNginx() {
			h.deployFallback443()
			h.reloadNginx()
		}
		return err
	}
	return nil
}

// managedInboundDefinition is a RelayDock-owned tag selected by its
// mutation-fence owner, with an optional durable inbound definition. It
// deliberately contains no unowned Xray tags. This is the ownership boundary
// used for managed-inbound authorization suspension so that a user's external Xray configuration
// keeps serving while RelayDock resources pause.
type managedInboundDefinition struct {
	tag     string
	inbound map[string]interface{}
}

// ApplyXrayAuthorization applies a control-plane managed-inbound authorization decision without
// stopping or restarting a running Xray process. Unauthorized servers lose
// only their RelayDock-owned inbounds through HandlerService; authorized
// servers add those inbounds back through the same runtime API.
//
// The persisted config remains intact. That preserves user configuration and
// lets an independently restarted Xray be reconciled without a destructive
// config rewrite. Repeated config updates are intentionally idempotent and
// retry a transient unavailable Xray API. A grant never starts a stopped core:
// historical panel actions and operator stops have no reliable durable distinction.
func (h *ManageHandler) ApplyXrayAuthorization(authorized bool) error {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()

	h.xrayAuthorized = authorized
	h.xrayAuthorizationKnown = true

	definitions, err := h.managedInboundDefinitionsLocked()
	if err != nil {
		return err
	}

	if authorized {
		if hasPendingInboundMutation(h.inboundMutationFences) {
			// The no-restart recovery path converges a crash-interrupted inbound
			// mutation through HandlerService. Do this only after authorization so
			// a pending durable inbound cannot be resurrected while suspended.
			if err := h.completeInboundMutationRecoveryAfterRuntimeStartLocked(); err != nil {
				return err
			}
			definitions, err = h.managedInboundDefinitionsLocked()
			if err != nil {
				return err
			}
		}
	}

	return h.applyManagedInboundAuthorizationLocked(authorized, definitions)
}

func (h *ManageHandler) xrayAuthorizedLocked() bool {
	// Test/legacy handlers constructed before this field existed behave like the
	// historic default: authorized until the control plane explicitly decides.
	return !h.xrayAuthorizationKnown || h.xrayAuthorized
}

// ConfigureEmbeddedXrayForStart applies the current authorization decision to
// a newly created embedded core before Start is called. It does not modify the
// durable Xray config; authorized runtime reconciliation adds suspended tags
// back later through the Xray API.
func (h *ManageHandler) ConfigureEmbeddedXrayForStart(ex *embedded.EmbeddedXray) error {
	if ex == nil {
		return fmt.Errorf("embedded Xray is nil")
	}
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	return h.configureEmbeddedXrayForStartLocked(ex)
}

func (h *ManageHandler) configureEmbeddedXrayForStartLocked(ex *embedded.EmbeddedXray) error {
	if h.xrayAuthorizedLocked() {
		ex.SetSuppressedInboundTags(nil)
		return nil
	}

	definitions, err := h.managedInboundDefinitionsLocked()
	if err != nil {
		return fmt.Errorf("resolve suspended managed inbounds: %w", err)
	}
	tags := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		tags = append(tags, definition.tag)
	}
	ex.SetSuppressedInboundTags(tags)
	return nil
}

func (h *ManageHandler) managedInboundDefinitionsLocked() ([]managedInboundDefinition, error) {
	if h.xrayAuthorizationInboundResolver != nil {
		return h.xrayAuthorizationInboundResolver()
	}
	if err := h.loadInboundMutationFencesLocked(); err != nil {
		return nil, err
	}
	return managedInboundDefinitionsFromInventory(h.inboundMutationFences, h.getInboundsFromConfig()), nil
}

func managedInboundDefinitionsFromInventory(
	fences map[string]inboundMutationFenceState,
	inbounds []map[string]interface{},
) []managedInboundDefinition {
	owned := make(map[string]struct{})
	for tag, state := range fences {
		tag = strings.TrimSpace(tag)
		if tag == "" || tag == "api" {
			continue
		}
		// A pending add has not committed an owner yet, but it must still stay
		// disabled until the server is authorized and recovery can resolve it.
		if strings.TrimSpace(state.Owner) != "" || state.Pending != nil {
			owned[tag] = struct{}{}
		}
	}
	if len(owned) == 0 {
		return nil
	}

	byTag := make(map[string]map[string]interface{}, len(owned))
	for _, inbound := range inbounds {
		tag, _ := inbound["tag"].(string)
		tag = strings.TrimSpace(tag)
		if _, ok := owned[tag]; !ok {
			continue
		}
		// The first source wins. RelayDock mutations persist into the primary
		// config; an external confdir duplicate must never cause us to overwrite
		// another component merely to satisfy authorization reconciliation.
		if _, exists := byTag[tag]; !exists {
			byTag[tag] = inbound
		}
	}

	// Keep every fenced tag, even when its durable definition has since been
	// removed. An authorization denial must still remove a stale runtime
	// listener. Re-authorization only adds entries whose durable config is
	// present (nil inbound below means remove-only).
	tags := make([]string, 0, len(owned))
	for tag := range owned {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	definitions := make([]managedInboundDefinition, 0, len(tags))
	for _, tag := range tags {
		definitions = append(definitions, managedInboundDefinition{tag: tag, inbound: byTag[tag]})
	}
	return definitions
}

func (h *ManageHandler) isManagedInboundTagLocked(tag string) bool {
	tag = strings.TrimSpace(tag)
	if tag == "" || tag == "api" {
		return false
	}
	state, ok := h.inboundMutationFences[tag]
	return ok && (strings.TrimSpace(state.Owner) != "" || state.Pending != nil)
}

func (h *ManageHandler) currentXrayStatusLocked() *ServiceStatus {
	if h.xrayStatusResolver != nil {
		return h.xrayStatusResolver()
	}
	return h.getXrayStatus()
}

func (h *ManageHandler) applyXrayAuthorizationLocked(authorized bool) error {
	definitions, err := h.managedInboundDefinitionsLocked()
	if err != nil {
		return err
	}
	return h.applyManagedInboundAuthorizationLocked(authorized, definitions)
}

// reapplyUnauthorizedInboundRemovalAfterRuntimeStartLocked closes the small
// window after Xray loads its durable config. It is called after restart and
// embedded lazy-start paths so a suspended managed inbound never remains
// active merely because Xray itself started successfully.
func (h *ManageHandler) reapplyUnauthorizedInboundRemovalAfterRuntimeStartLocked() error {
	if h.xrayAuthorizedLocked() {
		return nil
	}
	return h.applyXrayAuthorizationLocked(false)
}

func (h *ManageHandler) applyManagedInboundAuthorizationLocked(authorized bool, definitions []managedInboundDefinition) error {
	if len(definitions) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if h.xrayAuthorizationRuntimeApply != nil {
		if authorized {
			for _, definition := range definitions {
				if err := requireManagedWireGuardRuntimeActivation(definition); err != nil {
					return err
				}
			}
		}
		return h.xrayAuthorizationRuntimeApply(ctx, authorized, definitions)
	}

	if h.xrayMode == "embedded" {
		if h.embeddedXray == nil || !h.embeddedXray.IsRunning() {
			return fmt.Errorf("embedded Xray is not running")
		}
		active := make(map[string]struct{})
		for _, tag := range h.embeddedXray.ListInbounds() {
			active[tag] = struct{}{}
		}
		return h.applyManagedEmbeddedInboundAuthorization(authorized, definitions, active)
	}

	apiPort := h.findXrayAPIPort()
	if apiPort == 0 {
		return fmt.Errorf("xray API port not found")
	}
	clients, err := xrpc.New(ctx, constants.LocalhostIP, uint16(apiPort))
	if err != nil {
		return fmt.Errorf("connect xray: %w", err)
	}
	defer clients.Connection.Close()
	response, err := clients.Handler.ListInbounds(ctx, &command.ListInboundsRequest{IsOnlyTags: true})
	if err != nil {
		return fmt.Errorf("list xray inbounds: %w", err)
	}
	active := make(map[string]struct{}, len(response.GetInbounds()))
	for _, inbound := range response.GetInbounds() {
		active[inbound.GetTag()] = struct{}{}
	}
	return h.applyManagedExternalInboundAuthorization(ctx, clients.Handler, authorized, definitions, active)
}

func (h *ManageHandler) applyManagedEmbeddedInboundAuthorization(
	authorized bool,
	definitions []managedInboundDefinition,
	active map[string]struct{},
) error {
	var errs []error
	for _, definition := range definitions {
		_, running := active[definition.tag]
		if !authorized {
			if !running {
				continue
			}
			if err := h.embeddedXray.RemoveInbound(definition.tag); err != nil && !isMissingInboundError(err) {
				errs = append(errs, fmt.Errorf("disable managed inbound %s: %w", definition.tag, err))
			}
			continue
		}
		if err := requireManagedWireGuardRuntimeActivation(definition); err != nil {
			if running {
				if removeErr := h.embeddedXray.RemoveInbound(definition.tag); removeErr != nil && !isMissingInboundError(removeErr) {
					errs = append(errs, fmt.Errorf("suppress managed inbound %s after limiter mapping rejection: %w", definition.tag, removeErr))
				}
			}
			errs = append(errs, err)
			continue
		}
		if running {
			continue
		}
		if definition.inbound == nil {
			continue
		}
		rawConfig, err := buildRuntimeInboundConfig(definition.inbound)
		if err == nil {
			err = h.embeddedXray.AddInbound(rawConfig)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("enable managed inbound %s: %w", definition.tag, err))
		}
	}
	return errors.Join(errs...)
}

func (h *ManageHandler) applyManagedExternalInboundAuthorization(
	ctx context.Context,
	handlerClient command.HandlerServiceClient,
	authorized bool,
	definitions []managedInboundDefinition,
	active map[string]struct{},
) error {
	var errs []error
	for _, definition := range definitions {
		_, running := active[definition.tag]
		if !authorized {
			if !running {
				continue
			}
			if err := h.removeInbound(ctx, handlerClient, definition.tag); err != nil && !isMissingInboundError(err) {
				errs = append(errs, fmt.Errorf("disable managed inbound %s: %w", definition.tag, err))
			}
			continue
		}
		if err := requireManagedWireGuardRuntimeActivation(definition); err != nil {
			if running {
				if removeErr := h.removeInbound(ctx, handlerClient, definition.tag); removeErr != nil && !isMissingInboundError(removeErr) {
					errs = append(errs, fmt.Errorf("suppress managed inbound %s after limiter mapping rejection: %w", definition.tag, removeErr))
				}
			}
			errs = append(errs, err)
			continue
		}
		if running {
			continue
		}
		if definition.inbound == nil {
			continue
		}
		rawConfig, err := buildRuntimeInboundConfig(definition.inbound)
		if err == nil {
			_, err = handlerClient.AddInbound(ctx, &command.AddInboundRequest{Inbound: rawConfig})
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("enable managed inbound %s: %w", definition.tag, err))
		}
	}
	return errors.Join(errs...)
}

func requireManagedWireGuardRuntimeActivation(definition managedInboundDefinition) error {
	if definition.inbound == nil {
		return nil
	}
	if err := requireWireGuardInboundPeerMappings(definition.inbound); err != nil {
		return fmt.Errorf("enable managed inbound %s: WireGuard limiter mapping is not durable: %w", definition.tag, err)
	}
	return nil
}

func buildRuntimeInboundConfig(inbound map[string]interface{}) (*core.InboundHandlerConfig, error) {
	inboundJSON, err := json.Marshal(inbound)
	if err != nil {
		return nil, fmt.Errorf("marshal inbound: %w", err)
	}
	inboundConfig := &conf.InboundDetourConfig{}
	if err := json.Unmarshal(inboundJSON, inboundConfig); err != nil {
		return nil, fmt.Errorf("unmarshal inbound config: %w", err)
	}
	rawConfig, err := inboundConfig.Build()
	if err != nil {
		return nil, fmt.Errorf("build inbound config: %w", err)
	}
	return rawConfig, nil
}

// restartEmbeddedXray 重启已有的 embedded xray，处理 tunnel 模式端口冲突。
// nginx 控制走 nginxIsActive/nginxStop/nginxStart helper(docker 模式自动 fallback 到 binary 直接命令)。
func (h *ManageHandler) restartEmbeddedXray() error {
	stoppedNginx := false
	if h.configNeedsPort443() && !h.reusesExistingNginx() {
		if nginxIsActive() {
			log.Printf("[Manage] Stopping nginx before embedded xray restart (tunnel mode)")
			_ = nginxStop()
			stoppedNginx = true
		}
	}

	err := h.embeddedXray.Restart()

	if stoppedNginx {
		log.Printf("[Manage] Restarting nginx after embedded xray restart")
		_ = nginxStart()
	}

	return err
}

// configNeedsPort443 检查当前 xray 配置是否有 inbound 监听 443 端口。
func (h *ManageHandler) configNeedsPort443() bool {
	for _, p := range constants.DefaultXrayConfigPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var config struct {
			Inbounds []struct {
				Port json.Number `json:"port"`
			} `json:"inbounds"`
		}
		if json.Unmarshal(data, &config) != nil {
			continue
		}
		for _, ib := range config.Inbounds {
			if port, _ := ib.Port.Int64(); port == 443 {
				return true
			}
		}
		return false
	}
	return false
}

const fallback443Conf = `server {
    listen 443;
    listen [::]:443;
    proxy_pass 127.0.0.1:8001;
    proxy_protocol on;
}
`

func (h *ManageHandler) fallback443Path() string {
	return filepath.Join(constants.NginxPrimaryPrefixDir, "stream_servers", "xray_fallback_443.conf")
}

func (h *ManageHandler) deployFallback443() {
	path := h.fallback443Path()
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	if err := os.WriteFile(path, []byte(fallback443Conf), 0644); err != nil {
		log.Printf("[Manage] Failed to deploy fallback_443: %v", err)
	} else {
		log.Printf("[Manage] Deployed fallback_443 stream config")
	}
}

func (h *ManageHandler) removeFallback443() {
	path := h.fallback443Path()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("[Manage] Failed to remove fallback_443: %v", err)
	} else {
		log.Printf("[Manage] Removed fallback_443 stream config")
	}
}

func (h *ManageHandler) reloadNginx() {
	for _, bin := range constants.NginxBinarySearchPaths {
		if p, err := exec.LookPath(bin); err == nil {
			_ = exec.Command(p, "-s", "reload").Run()
			return
		}
	}
	_ = exec.Command("systemctl", "reload", "nginx").Run()
}

// lazyStartEmbeddedXray 在 embedded 模式下延迟初始化 xray 实例。
func (h *ManageHandler) lazyStartEmbeddedXray() error {
	for _, p := range constants.DefaultXrayConfigPaths {
		if _, err := os.Stat(p); err == nil {
			log.Printf("[Manage] Lazy-starting embedded Xray with config: %s", p)
			// systemctl stop/disable xray:docker 镜像里没有外部 xray,跳过 systemctl 调用
			// (失败 noise 也省了);裸机仍然保留原行为停掉外部 xray 释放端口
			if !util.IsDocker() {
				_ = exec.Command("systemctl", "stop", "xray").Run()
				_ = exec.Command("systemctl", "disable", "xray").Run()
			}

			// 先停 nginx 释放端口（tunnel 模式 xray 需要监听 443）
			stoppedNginx := false
			if nginxIsActive() && !h.reusesExistingNginx() {
				log.Printf("[Manage] Stopping nginx before embedded xray start")
				_ = nginxStop()
				stoppedNginx = true
			}

			ex := embedded.New(p)
			if err := h.configureEmbeddedXrayForStartLocked(ex); err != nil {
				if stoppedNginx {
					_ = nginxStart()
				}
				return fmt.Errorf("prepare embedded xray authorization filter: %w", err)
			}
			if err := ex.Start(); err != nil {
				log.Printf("[Manage] Embedded xray start failed: %v", err)
				if stoppedNginx {
					_ = nginxStart()
				}
				return fmt.Errorf("start embedded xray: %w", err)
			}
			h.embeddedXray = ex
			if !h.xrayAuthorizedLocked() {
				// An embedded start while panel-managed inbound authorization is disabled must
				// not leave config-loaded RelayDock inbounds active. Reapply the
				// runtime removal immediately; unowned embedded config stays up.
				if err := h.reapplyUnauthorizedInboundRemovalAfterRuntimeStartLocked(); err != nil {
					log.Printf("[Manage] Embedded Xray started while unauthorized; managed inbound disable deferred: %v", err)
				}
			}
			if h.onEmbeddedXrayStart != nil {
				h.onEmbeddedXrayStart(ex)
			}

			if stoppedNginx {
				log.Printf("[Manage] Restarting nginx after embedded xray start")
				_ = nginxStart()
			}
			return nil
		}
	}
	return fmt.Errorf("no xray config found for embedded mode")
}

// 校验请求身份（token + User-Agent）。
func (h *ManageHandler) authenticate(r *http.Request) bool {
	// WS RPC 路径:请求由 client.go 的 handleRPCCall 构造内存 *http.Request 喂给共享 mux,
	// WS 层已经做了 securechan ECDH + token + capabilities 验证,此处放行不再做 Bearer 检查。
	// 该头由 agent 自己内部设置,真正从外部网络收到带这个头的请求也不能绕过 WS 认证 —
	// 因为 HTTP listener 上没有 WS 层,真正的 X-WS-RPC 仅出现在我们内部 ServeHTTP 调用里。
	// 不过保险起见,只要外部能伪造头,就把 listener 上的也卡住:WS RPC 入口走 net/http 内存,
	// 不经过 listener,所以判断 RemoteAddr=="ws-rpc"(由 dispatcher 强制设置)是更稳的标记。
	if r.Header.Get("X-WS-RPC") == "1" && r.RemoteAddr == "ws-rpc" {
		return true
	}

	if !constants.IsAgentUserAgent(r.Header.Get(constants.HeaderUserAgent)) {
		return false
	}

	expected := h.currentToken()
	if expected == "" {
		return true
	}

	token, ok := strings.CutPrefix(r.Header.Get(constants.HeaderAuthorization), constants.BearerPrefix)
	return ok && constantTimeTokenEqual(token, expected)
}

// 输出 JSON 响应。
func writeJSON(w http.ResponseWriter, statusCode int, data interface{}) {
	w.Header().Set(constants.HeaderContentType, constants.ContentTypeJSON)
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(data)
}

// 输出错误响应。
func writeError(w http.ResponseWriter, statusCode int, message string) {
	writeJSON(w, statusCode, map[string]interface{}{
		"success": false,
		"error":   message,
	})
}

// ================== 系统服务状态 ==================

// ServicesStatusResponse 表示服务状态查询响应。
type ServicesStatusResponse struct {
	Success bool           `json:"success"`
	Xray    *ServiceStatus `json:"xray,omitempty"`
	Nginx   *ServiceStatus `json:"nginx,omitempty"`
}

// ServiceStatus 表示单个服务状态。
type ServiceStatus struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Version   string `json:"version,omitempty"`
}

// 处理 GET /api/child/services/status。
func (h *ManageHandler) HandleServicesStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	response := ServicesStatusResponse{
		Success: true,
		Xray:    h.getXrayStatus(),
		Nginx:   h.getNginxStatus(),
	}

	writeJSON(w, http.StatusOK, response)
}

func (h *ManageHandler) getXrayStatus() *ServiceStatus {
	status := &ServiceStatus{}

	if h.xrayMode == "embedded" {
		status.Installed = true
		vs := core.VersionStatement()
		if len(vs) > 0 {
			status.Version = vs[0]
		}
		h.embeddedMu.Lock()
		status.Running = h.embeddedXray != nil && h.embeddedXray.IsRunning()
		h.embeddedMu.Unlock()
		return status
	}

	xrayPath, err := exec.LookPath("xray")
	if err != nil {
		for _, p := range constants.XrayBinarySearchPaths {
			if _, err := os.Stat(p); err == nil {
				xrayPath = p
				break
			}
		}
	}

	if xrayPath != "" {
		status.Installed = true
		cmd := exec.Command(xrayPath, "version")
		output, err := cmd.Output()
		if err == nil {
			lines := strings.Split(string(output), "\n")
			if len(lines) > 0 {
				status.Version = strings.TrimSpace(lines[0])
			}
		}
	}

	// 优先使用 systemctl 检查
	cmd := exec.Command("systemctl", "is-active", "xray")
	output, _ := cmd.Output()
	if strings.TrimSpace(string(output)) == "active" {
		status.Running = true
		return status
	}

	// 兜底：用 pgrep 检查 xray 进程
	pgrepCmd := exec.Command("pgrep", "-x", "xray")
	if err := pgrepCmd.Run(); err == nil {
		status.Running = true
		return status
	}

	// 兜底：用 ps 检查包含 "xray" 的进程
	psCmd := exec.Command("bash", "-c", "ps aux | grep -v grep | grep -E '[x]ray' | head -1")
	if output, err := psCmd.Output(); err == nil && len(strings.TrimSpace(string(output))) > 0 {
		status.Running = true
	}

	return status
}

func (h *ManageHandler) getNginxStatus() *ServiceStatus {
	status := &ServiceStatus{}

	// 先查 PATH，再查编译安装路径
	nginxPath, err := exec.LookPath("nginx")
	if err != nil {
		for _, candidate := range constants.NginxBinarySearchPaths {
			if strings.Contains(candidate, "/") {
				if _, statErr := os.Stat(candidate); statErr == nil {
					nginxPath = candidate
					err = nil
					break
				}
			}
		}
	}
	if err == nil {
		status.Installed = true
		cmd := exec.Command(nginxPath, "-v")
		output, err := cmd.CombinedOutput()
		if err == nil {
			status.Version = strings.TrimSpace(string(output))
		}
	}

	if nginxInstalling.Load() {
		status.Version = "安装中..."
	}

	// 优先使用 systemctl 检查
	cmd := exec.Command("systemctl", "is-active", "nginx")
	output, _ := cmd.Output()
	if strings.TrimSpace(string(output)) == "active" {
		status.Running = true
		return status
	}

	// 兜底：用 pgrep 检查 nginx 进程
	pgrepCmd := exec.Command("pgrep", "-x", "nginx")
	if err := pgrepCmd.Run(); err == nil {
		status.Running = true
		return status
	}

	// 兜底：用 ps 检查 nginx master 进程
	psCmd := exec.Command("bash", "-c", "ps aux | grep -v grep | grep -E 'nginx: master' | head -1")
	if output, err := psCmd.Output(); err == nil && len(strings.TrimSpace(string(output))) > 0 {
		status.Running = true
	}

	return status
}

// ================== 服务控制 ==================

// ServiceControlRequest 表示服务控制请求。
type ServiceControlRequest struct {
	Service   string `json:"service"`
	Action    string `json:"action"`
	NginxMode string `json:"nginx_mode"`
}

// serviceFailureDetail 在 nginx/xray 启停失败时抓取真实失败原因:
// 先用配置测试(nginx -t / xray -test)给出具体错误(证书缺失、端口占用、配置语法等),
// 再附加 journalctl 最近日志兜底。systemctl 自身只会给"see journalctl"这类笼统提示,这里把真实原因带回主控。
func serviceFailureDetail(service string) string {
	var parts []string
	switch service {
	case "nginx":
		for _, bin := range constants.NginxBinarySearchPaths {
			if p, err := exec.LookPath(bin); err == nil {
				if out, _ := exec.Command(p, "-t").CombinedOutput(); len(strings.TrimSpace(string(out))) > 0 {
					parts = append(parts, "nginx -t: "+strings.TrimSpace(string(out)))
				}
				break
			}
		}
	case "xray":
		if p, err := exec.LookPath("xray"); err == nil {
			for _, cfg := range constants.DefaultXrayConfigPaths {
				if _, e := os.Stat(cfg); e == nil {
					if out, _ := exec.Command(p, "run", "-test", "-config", cfg).CombinedOutput(); len(strings.TrimSpace(string(out))) > 0 {
						parts = append(parts, "xray 配置检查: "+strings.TrimSpace(string(out)))
					}
					break
				}
			}
		}
	}
	if out, _ := exec.Command("journalctl", "-u", service, "-n", "12", "--no-pager", "-o", "cat").CombinedOutput(); len(strings.TrimSpace(string(out))) > 0 {
		parts = append(parts, "日志: "+strings.TrimSpace(string(out)))
	}
	return strings.Join(parts, " | ")
}

// 处理 POST /api/child/services/control。
func (h *ManageHandler) HandleServiceControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req ServiceControlRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if req.Service != "xray" && req.Service != "nginx" {
		writeError(w, http.StatusBadRequest, "Invalid service. Must be 'xray' or 'nginx'")
		return
	}

	if req.Action != "start" && req.Action != "stop" && req.Action != "restart" {
		writeError(w, http.StatusBadRequest, "Invalid action. Must be 'start', 'stop', or 'restart'")
		return
	}
	if strings.TrimSpace(req.NginxMode) != "" {
		requestedMode, err := normalizeNginxMode(req.NginxMode)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		// A single service request may tighten the ownership boundary when the
		// control-plane update is still in flight. It must never downgrade an
		// already protected runtime back to managed mode.
		if requestedMode == constants.NginxModeReuseExisting {
			h.SetNginxMode(requestedMode)
		}
	}
	if req.Service == "nginx" && h.rejectExternalNginxMutation(w) {
		return
	}

	if req.Service == "xray" && req.Action == "restart" {
		if err := h.RestartXray(); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("重启 xray 失败: %v %s", err, serviceFailureDetail("xray")))
			return
		}
	} else if req.Service == "xray" && req.Action == "stop" {
		h.StopXray()
	} else if req.Service == "xray" && req.Action == "start" {
		if err := h.StartXray(); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("启动 xray 失败: %v %s", err, serviceFailureDetail("xray")))
			return
		}
	} else {
		cmd := exec.Command("systemctl", req.Action, req.Service)
		output, err := cmd.CombinedOutput()
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("%s %s 失败: %v %s | %s", req.Action, req.Service, err, strings.TrimSpace(string(output)), serviceFailureDetail(req.Service)))
			return
		}
	}
	log.Printf("[Manage] Service %s: %s", req.Service, req.Action)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("Service %s %sed successfully", req.Service, req.Action),
	})
}

// ================== Xray 安装 ==================

// 处理 POST /api/child/xray/install。
func (h *ManageHandler) HandleXrayInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	targetVersion, err := decodeXrayInstallRequest(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Docker 镜像里强制 embedded 模式,xray-core 作为 Go 库编进 binary,不需要外部 xray;
	// install-release.sh 内部走 systemctl,容器里跑不通也没意义。
	if util.IsDocker() {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Docker 镜像内置 embedded xray-core,无需安装外部 xray binary",
		})
		return
	}
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Xray installation blocked: "+err.Error())
		return
	}

	if targetVersion == "" {
		log.Printf("[Manage] Installing latest Xray...")
	} else {
		log.Printf("[Manage] Installing Xray %s...", targetVersion)
	}

	cmd := newXrayInstallCommand(r.Context(), targetVersion)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	if err != nil {
		log.Printf("[Manage] Xray installation failed: %v, stderr: %s", err, stderr.String())
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Installation failed: %v", err))
		return
	}

	log.Printf("[Manage] Xray installed successfully")

	// 若无配置则下发默认配置
	h.deployDefaultXrayConfigLocked()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Xray installed successfully",
		"output":  stdout.String(),
	})
}

// 处理 POST /api/child/xray/remove。
func (h *ManageHandler) HandleXrayRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Xray removal blocked: "+err.Error())
		return
	}

	log.Printf("[Manage] Removing Xray...")

	cmd := exec.Command("bash", "-c", "bash -c \"$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)\" @ remove")
	cmd.Env = os.Environ()

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		log.Printf("[Manage] Xray removal failed: %v, stderr: %s", err, stderr.String())
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Removal failed: %v", err))
		return
	}

	log.Printf("[Manage] Xray removed successfully")

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Xray removed successfully",
		"output":  stdout.String(),
	})
}

// ================== Xray 配置 ==================

// 处理 GET/POST /api/child/xray/config。
func (h *ManageHandler) HandleXrayConfig(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.getXrayConfig(w, r)
	case http.MethodPost:
		h.setXrayConfig(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) getXrayConfig(w http.ResponseWriter, r *http.Request) {
	configPaths := constants.DefaultXrayConfigPaths

	var configPath string
	var content []byte
	var err error

	for _, p := range configPaths {
		content, err = os.ReadFile(p)
		if err == nil {
			configPath = p
			break
		}
	}

	// config 文件不存在时不再 404 —— 主控前端打开 Xray 配置 dialog 需要一个总能成功的入口,
	// 即便 xray 没装 / 配置被删,也应该让用户能在空 textarea 里粘贴 / 编辑配置后下发。
	// 返回空 config + 默认 path(后续 setXrayConfig 写盘也用这个 path)。
	if configPath == "" {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":  true,
			"path":     constants.DefaultXrayConfigPaths[0],
			"config":   "",
			"is_empty": true,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"path":    configPath,
		"config":  string(content),
	})
}

func (h *ManageHandler) setXrayConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Config string `json:"config"`
		Path   string `json:"path,omitempty"`
		// Force=true 跳过 xray test 验证(默认必测)。
		// 通常仅用于本地调试 / 主控判定配置确实有效需强制下发的边界场景。
		Force bool `json:"force,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	var js json.RawMessage
	if err := json.Unmarshal([]byte(req.Config), &js); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON config")
		return
	}

	configPath := req.Path
	if configPath == "" {
		configPath = constants.DefaultXrayConfigPaths[0]
	}

	// 主控正常下发 xray 配置只带 config(走默认路径);带 path 时必须落在 xray 配置目录内,
	// 杜绝"主控被攻破后用 req.Path 任意写文件 → RCE"。
	if req.Path != "" && !util.PathWithinDirs(req.Path, xrayWriteDirs()) {
		writeError(w, http.StatusForbidden, "config path outside allowed xray directories")
		return
	}

	// Whole-config saves can change every public inbound at once. Serialize them
	// with the granular inbound API and retain an exact disk snapshot for
	// firewall-failure rollback.
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Xray config mutation blocked: "+err.Error())
		return
	}
	snapshot, err := captureConfigFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to snapshot config: %v", err))
		return
	}

	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to create directory: %v", err))
		return
	}

	// 即便主控推过来的整段 config 本身带重复 tag(历史 bug 残留 / 老版本主控混入),
	// 也要在写盘前去重 — xray 启动时同 tag 入站会失败。
	rawConfig := []byte(req.Config)
	if parsed := map[string]interface{}{}; json.Unmarshal(rawConfig, &parsed) == nil {
		ibRem := dedupeTaggedArrayInPlace(parsed, "inbounds")
		obRem := dedupeTaggedArrayInPlace(parsed, "outbounds")
		if ibRem > 0 || obRem > 0 {
			if deduped, err := json.MarshalIndent(parsed, "", "  "); err == nil {
				rawConfig = deduped
				log.Printf("[Manage] setXrayConfig: stripped %d duplicate inbound(s) and %d duplicate outbound(s) before write", ibRem, obRem)
			}
		}
	}
	if err := embedded.ValidateConfigProtocols(rawConfig); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// 写盘前用 xray test 验证(默认必测)— 阻止坏配置写入磁盘后引发 xray 启动失败 → 用户被迫 SSH 救援。
	// 外置 + 系统装了 xray 优先用命令(认 fork 字段);否则用 xray-core 库(基于 LoadJSONConfig)。
	if !req.Force {
		if testErr, output, method := runXrayTest(r.Context(), h.xrayMode, rawConfig); testErr != nil {
			log.Printf("[Manage] setXrayConfig refused write: xray test failed (%s): %v\n%s", method, testErr, output)
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"success": false,
				"message": fmt.Sprintf("xray config test failed: %v", testErr),
				"output":  output,
				"method":  method,
			})
			return
		}
	}

	if err := os.WriteFile(configPath, rawConfig, 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to write config: %v", err))
		return
	}
	if firewallErr := h.reconcileInboundFirewall(); firewallErr != nil {
		rollbackErr := restoreConfigFile(configPath, snapshot)
		if rollbackErr == nil {
			rollbackErr = h.reconcileInboundFirewall()
		}
		message := fmt.Sprintf("Failed to synchronize inbound firewall: %v", firewallErr)
		if rollbackErr == nil {
			message += "; config and firewall state restored"
		} else {
			message += "; rollback failed: " + rollbackErr.Error()
		}
		writeError(w, http.StatusInternalServerError, message)
		return
	}

	log.Printf("[Manage] Xray config saved to %s", configPath)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Config saved successfully",
		"path":    configPath,
	})
}

// runXrayTest 验证一份 xray config 是否合法,返回 (err, output, method)。
// 测试不绑定端口,不和当前 running 的 xray 实例冲突。
//
// 分模式策略:
//   - mode != "embedded" + 系统装了 xray → exec `xray run -test -config <tmpfile>`(认 fork 字段、完整 -test 语义)
//   - 否则(embedded / external 但 PATH 无 xray) → embedded.TestConfigJSON(库调用 confserial.LoadJSONConfig)
//
// method 取值 "xray-cli" / "xray-library" — 前端可据此显示验证手段。
func runXrayTest(ctx context.Context, xrayMode string, rawConfig []byte) (err error, output, method string) {
	if validationErr := embedded.ValidateConfigProtocols(rawConfig); validationErr != nil {
		return validationErr, "", "agent-policy"
	}
	if xrayMode != "embedded" {
		if p, lookErr := exec.LookPath("xray"); lookErr == nil {
			tmpfile, terr := os.CreateTemp("", "xray-test-*.json")
			if terr == nil {
				_, _ = tmpfile.Write(rawConfig)
				_ = tmpfile.Close()
				defer os.Remove(tmpfile.Name())

				tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				out, cerr := exec.CommandContext(tctx, p, "run", "-test", "-config", tmpfile.Name()).CombinedOutput()
				return cerr, strings.TrimSpace(string(out)), "xray-cli"
			}
		}
	}
	if lerr := embedded.TestConfigJSON(rawConfig); lerr != nil {
		return lerr, "", "xray-library"
	}
	return nil, "", "xray-library"
}

// HandleXrayTestConfig 接收一份完整 xray config(JSON 文本),验证合法性,返回 {ok, error, output, method}。
// 主控的 Xray 配置 dialog "保存"前会调一次本接口,失败则拒绝下发,从源头杜绝写入坏 config 引发 xray 启动失败。
func (h *ManageHandler) HandleXrayTestConfig(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		Config string `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if strings.TrimSpace(req.Config) == "" {
		writeError(w, http.StatusBadRequest, "config is empty")
		return
	}

	testErr, output, method := runXrayTest(r.Context(), h.xrayMode, []byte(req.Config))
	resp := map[string]interface{}{
		"ok":     testErr == nil,
		"output": output,
		"method": method,
	}
	if testErr != nil {
		resp["error"] = testErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

// ================== Xray 系统配置 ==================

// XraySystemConfig 表示 Xray 系统配置状态。
type XraySystemConfig struct {
	MetricsEnabled bool   `json:"metrics_enabled"`
	MetricsListen  string `json:"metrics_listen"`
	StatsEnabled   bool   `json:"stats_enabled"`
	GrpcEnabled    bool   `json:"grpc_enabled"`
	GrpcPort       int    `json:"grpc_port"`
}

// 处理 GET/POST /api/child/xray/system-config。
func (h *ManageHandler) HandleXraySystemConfig(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.getXraySystemConfig(w, r)
	case http.MethodPost:
		h.updateXraySystemConfig(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) getXraySystemConfig(w http.ResponseWriter, r *http.Request) {
	configPath := h.findXrayConfigPath()
	if configPath == "" {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}

	content, err := os.ReadFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to read config: %v", err))
		return
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Invalid JSON: %v", err))
		return
	}

	sysConfig := &XraySystemConfig{
		MetricsListen: constants.DefaultMetricsListen,
		GrpcPort:      46736,
	}

	if metrics, ok := config["metrics"].(map[string]interface{}); ok {
		sysConfig.MetricsEnabled = true
		if listen, ok := metrics["listen"].(string); ok {
			sysConfig.MetricsListen = listen
		}
	}

	if _, ok := config["stats"]; ok {
		sysConfig.StatsEnabled = true
	}

	if api, ok := config["api"].(map[string]interface{}); ok {
		if _, hasTag := api["tag"]; hasTag {
			sysConfig.GrpcEnabled = true
		}
	}

	if inbounds, ok := config["inbounds"].([]interface{}); ok {
		for _, ib := range inbounds {
			if inbound, ok := ib.(map[string]interface{}); ok {
				if tag, _ := inbound["tag"].(string); tag == "api" {
					if port, ok := inbound["port"].(float64); ok {
						sysConfig.GrpcPort = int(port)
					}
					break
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"config":  sysConfig,
	})
}

func (h *ManageHandler) updateXraySystemConfig(w http.ResponseWriter, r *http.Request) {
	var req XraySystemConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Xray system config mutation blocked: "+err.Error())
		return
	}

	configPath := h.findXrayConfigPath()
	if configPath == "" {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}

	content, err := os.ReadFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to read config: %v", err))
		return
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Invalid JSON: %v", err))
		return
	}

	if req.MetricsEnabled {
		config["metrics"] = map[string]interface{}{
			"tag":    "Metrics",
			"listen": req.MetricsListen,
		}
	} else {
		delete(config, "metrics")
	}

	if req.StatsEnabled {
		config["stats"] = map[string]interface{}{}
		config["policy"] = map[string]interface{}{
			"levels": map[string]interface{}{
				"0": map[string]interface{}{
					"handshake":         float64(5),
					"connIdle":          float64(300),
					"uplinkOnly":        float64(2),
					"downlinkOnly":      float64(2),
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]interface{}{
				"statsInboundUplink":    true,
				"statsInboundDownlink":  true,
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		}
	} else {
		delete(config, "stats")
		delete(config, "policy")
	}

	if req.GrpcEnabled {
		config["api"] = map[string]interface{}{
			"tag":      "api",
			"services": []interface{}{"HandlerService", "LoggerService", "StatsService", "RoutingService"},
		}

		hasAPIInbound := false
		if inbounds, ok := config["inbounds"].([]interface{}); ok {
			for i, ib := range inbounds {
				if inbound, ok := ib.(map[string]interface{}); ok {
					if tag, _ := inbound["tag"].(string); tag == "api" {
						inbound["port"] = float64(req.GrpcPort)
						inbounds[i] = inbound
						hasAPIInbound = true
						break
					}
				}
			}
			if !hasAPIInbound {
				apiInbound := map[string]interface{}{
					"tag":      "api",
					"port":     float64(req.GrpcPort),
					"listen":   constants.LocalhostIP,
					"protocol": "dokodemo-door",
					"settings": map[string]interface{}{
						"address": constants.LocalhostIP,
					},
				}
				config["inbounds"] = append([]interface{}{apiInbound}, inbounds...)
			}
		} else {
			config["inbounds"] = []interface{}{
				map[string]interface{}{
					"tag":      "api",
					"port":     float64(req.GrpcPort),
					"listen":   constants.LocalhostIP,
					"protocol": "dokodemo-door",
					"settings": map[string]interface{}{
						"address": constants.LocalhostIP,
					},
				},
			}
		}

		h.ensureAPIRoutingRule(config)
	} else {
		delete(config, "api")
		if inbounds, ok := config["inbounds"].([]interface{}); ok {
			newInbounds := make([]interface{}, 0)
			for _, ib := range inbounds {
				if inbound, ok := ib.(map[string]interface{}); ok {
					if tag, _ := inbound["tag"].(string); tag != "api" {
						newInbounds = append(newInbounds, inbound)
					}
				}
			}
			config["inbounds"] = newInbounds
		}
		h.removeAPIRoutingRule(config)
	}

	backupPath := configPath + ".backup"
	if err := os.WriteFile(backupPath, content, 0644); err != nil {
		log.Printf("[Manage] Warning: failed to backup config: %v", err)
	}

	newContent, _ := json.MarshalIndent(config, "", "    ")
	if err := writeXrayConfigAtomic(configPath, newContent); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to write config: %v", err))
		return
	}

	if err := h.restartXrayLocked(); err != nil {
		log.Printf("[Manage] Warning: failed to restart xray: %v", err)
	}

	log.Printf("[Manage] Xray system config updated: metrics=%v, stats=%v, grpc=%v",
		req.MetricsEnabled, req.StatsEnabled, req.GrpcEnabled)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "System config updated, Xray restarted",
	})
}

func (h *ManageHandler) ensureAPIRoutingRule(config map[string]interface{}) {
	routing, ok := config["routing"].(map[string]interface{})
	if !ok {
		routing = map[string]interface{}{
			"domainStrategy": "IPIfNonMatch",
			"rules":          []interface{}{},
		}
		config["routing"] = routing
	}

	rules, ok := routing["rules"].([]interface{})
	if !ok {
		rules = []interface{}{}
	}

	for _, r := range rules {
		if rule, ok := r.(map[string]interface{}); ok {
			if outboundTag, _ := rule["outboundTag"].(string); outboundTag == "api" {
				return
			}
		}
	}

	apiRule := map[string]interface{}{
		"type":        "field",
		"inboundTag":  []interface{}{"api"},
		"outboundTag": "api",
	}
	routing["rules"] = append([]interface{}{apiRule}, rules...)
}

func (h *ManageHandler) removeAPIRoutingRule(config map[string]interface{}) {
	routing, ok := config["routing"].(map[string]interface{})
	if !ok {
		return
	}

	rules, ok := routing["rules"].([]interface{})
	if !ok {
		return
	}

	newRules := make([]interface{}, 0)
	for _, r := range rules {
		if rule, ok := r.(map[string]interface{}); ok {
			if outboundTag, _ := rule["outboundTag"].(string); outboundTag != "api" {
				newRules = append(newRules, rule)
			}
		}
	}
	routing["rules"] = newRules
}

// ================== Nginx 安装 ==================

// 处理 POST /api/child/nginx/install。
func (h *ManageHandler) HandleNginxInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if h.rejectExternalNginxMutation(w) {
		return
	}

	if nginxInstalling.Load() {
		writeError(w, http.StatusConflict, "Nginx installation already in progress")
		return
	}

	var req struct {
		Domain string `json:"domain"`
	}
	json.NewDecoder(r.Body).Decode(&req)

	// Docker 镜像已经 apt 预装 nginx + symlink 兼容 /usr/local/nginx/* 路径,
	// 不需要跑 install-nginx.sh(脚本依赖 systemd,容器里跑不通)。
	// 跟主控 installNginxLocal 早返做法一致。
	if util.IsDocker() {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Docker 镜像已预装 nginx,无需安装",
		})
		return
	}

	log.Printf("[Manage] Starting Nginx installation (async)...")
	nginxInstalling.Store(true)

	go func() {
		defer nginxInstalling.Store(false)

		cmd := exec.Command("bash", "-c",
			`curl -fsSL https://raw.githubusercontent.com/violetaini/relaydock/main/install-nginx.sh | bash`)
		cmd.Env = os.Environ()

		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		if err := cmd.Run(); err != nil {
			log.Printf("[Manage] Nginx installation failed: %v, stderr: %s", err, stderr.String())
			return
		}
		log.Printf("[Manage] Nginx installed successfully")

		if req.Domain != "" {
			deployNginxSSLConfig(req.Domain)
		}
	}()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Nginx installation started, please check status later",
	})
}

// 处理 POST /api/child/nginx/remove。
func (h *ManageHandler) HandleNginxRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if h.rejectExternalNginxMutation(w) {
		return
	}

	log.Printf("[Manage] Removing Nginx...")

	cmd := exec.Command("bash", "-c",
		`curl -fsSL https://raw.githubusercontent.com/violetaini/relaydock/main/uninstall-nginx.sh | bash -s -- -y`)
	cmd.Env = os.Environ()

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		log.Printf("[Manage] Nginx removal failed: %v, stderr: %s", err, stderr.String())
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Removal failed: %v", err))
		return
	}

	log.Printf("[Manage] Nginx removed successfully")

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Nginx removed successfully",
	})
}

// ================== Nginx 配置 ==================

// 处理 GET/POST /api/child/nginx/config。
func (h *ManageHandler) HandleNginxConfig(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.getNginxConfig(w, r)
	case http.MethodPost:
		if h.rejectExternalNginxMutation(w) {
			return
		}
		h.setNginxConfig(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) getNginxConfig(w http.ResponseWriter, r *http.Request) {
	configPaths := constants.DefaultNginxConfigPaths

	var configPath string
	var content []byte
	var err error

	for _, p := range configPaths {
		content, err = os.ReadFile(p)
		if err == nil {
			configPath = p
			break
		}
	}

	if configPath == "" {
		writeError(w, http.StatusNotFound, "Nginx config not found")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"path":    configPath,
		"config":  string(content),
	})
}

func (h *ManageHandler) setNginxConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Config string `json:"config"`
		Path   string `json:"path,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	configPath := req.Path
	if configPath == "" {
		configPath = constants.DefaultNginxConfigPaths[0]
	}

	// 带 path 时必须落在 nginx 配置目录内,杜绝任意路径写(主控被攻破时的 RCE 主链)。
	if req.Path != "" && !util.PathWithinDirs(req.Path, nginxWriteDirs()) {
		writeError(w, http.StatusForbidden, "config path outside allowed nginx directories")
		return
	}

	backupPath := configPath + ".bak." + time.Now().Format("20060102150405")
	if content, err := os.ReadFile(configPath); err == nil {
		os.WriteFile(backupPath, content, 0644)
	}

	if err := os.WriteFile(configPath, []byte(req.Config), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to write config: %v", err))
		return
	}

	cmd := exec.Command("nginx", "-t")
	output, err := cmd.CombinedOutput()
	if err != nil {
		if backup, err := os.ReadFile(backupPath); err == nil {
			os.WriteFile(configPath, backup, 0644)
		}
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Invalid nginx config: %s", string(output)))
		return
	}

	log.Printf("[Manage] Nginx config saved to %s", configPath)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Config saved successfully",
		"path":    configPath,
	})
}

// ================== 系统信息 ==================

// 处理 GET /api/child/system/info。
// logServiceUnits 是 journalctl 允许查询的 systemd unit 白名单。
// 入参永远不进 exec —— service 名先在此映射,映射不到直接拒绝,杜绝任意 unit 查询/命令注入。
var logServiceUnits = map[string]string{
	"xray":  "xray",
	"nginx": "nginx",
}

// HandleGetLogs 返回本机最近 N 行日志,供主控「Agent 日志」页展示。
//
//	service=agent → 读 agent 自身的日志文件(lumberjack,h.logPath)。这条路 systemd 与 Docker
//	               部署都通,因为 agent 早已 log.SetOutput 到文件(见 cmd/relaydock-agent 的 setupLogging)。
//	service=xray/nginx → journalctl -u <unit>(白名单)。Docker 部署无 systemd → 返回明确提示。
func (h *ManageHandler) HandleGetLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	service := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service")))
	if service == "" {
		service = "agent"
	}
	lines := 200
	if v := r.URL.Query().Get("lines"); v != "" {
		if n := parseIntClamp(v, 1, 2000); n > 0 {
			lines = n
		}
	}

	var content string
	switch service {
	case "agent":
		path := h.logPath
		if path == "" {
			writeError(w, http.StatusInternalServerError, "agent log path not configured")
			return
		}
		out, err := tailLogFile(path, lines)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("read agent log: %v", err))
			return
		}
		content = out
	case "xray", "nginx":
		// 内嵌模式下 xray 跑在 agent 进程内,没有独立 systemd unit,access log 落在
		// xrayAccessLogPath 文件里(见 embedded.AccessLogPath)。查 journalctl -u xray
		// 只会得到空 —— 那个 unit 不存在。故内嵌模式直接读文件。
		if service == "xray" && h.xrayMode == "embedded" {
			if h.xrayAccessLogPath == "" {
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"success": false,
					"message": "内嵌 xray access log 路径未配置",
					"logs":    "",
				})
				return
			}
			out, err := tailLogFile(h.xrayAccessLogPath, lines)
			if err != nil {
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"success": false,
					"message": fmt.Sprintf("读取 xray access log 失败(可能还没有连接产生日志): %v", err),
					"logs":    "",
				})
				return
			}
			content = out
			break
		}
		unit := logServiceUnits[service] // 白名单,入参不进 exec
		out, err := exec.Command("journalctl", "-u", unit, "-n", fmt.Sprintf("%d", lines), "--no-pager", "-o", "cat").CombinedOutput()
		if err != nil {
			// 容器内无 systemd → journalctl 不存在/失败 → 明确提示,而非一个看不懂的错误
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success": false,
				"message": fmt.Sprintf("journalctl 不可用(Docker 部署无 systemd?): %v", err),
				"logs":    strings.TrimSpace(string(out)),
			})
			return
		}
		content = strings.TrimSpace(string(out))
	default:
		writeError(w, http.StatusBadRequest, "unsupported service (agent/xray/nginx)")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"service": service,
		"logs":    content,
	})
}

// parseIntClamp 解析并夹在 [lo,hi];失败返回 0。
func parseIntClamp(s string, lo, hi int) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
		if n > hi {
			return hi
		}
	}
	if n < lo {
		return 0
	}
	return n
}

// tailLogFile 返回文件最后 n 行(反向 8KB 分块,与主控 tailFile 同思路)。
func tailLogFile(path string, n int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return "", err
	}
	const chunk = 8192
	size := stat.Size()
	if size == 0 {
		return "", nil
	}
	var buf []byte
	off := size
	nl := 0
	for off > 0 && nl <= n {
		rd := int64(chunk)
		if rd > off {
			rd = off
		}
		off -= rd
		b := make([]byte, rd)
		if _, err := f.ReadAt(b, off); err != nil && err != io.EOF {
			return "", err
		}
		buf = append(b, buf...)
		nl = bytes.Count(buf, []byte{'\n'})
	}
	for len(buf) > 0 && buf[len(buf)-1] == '\n' {
		buf = buf[:len(buf)-1]
	}
	lines := bytes.Split(buf, []byte{'\n'})
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return string(bytes.Join(lines, []byte{'\n'})), nil
}

func (h *ManageHandler) HandleSystemInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	info := map[string]interface{}{
		"success":       true,
		"agent_version": version.Version, // 主控用这个对比 GitHub latest tag 决定是否提示升级
		"capabilities": map[string]bool{
			constants.CapabilityAgentUninstallV2:       h.supportsAgentUninstallV2(),
			constants.CapabilityXrayVersionSelectV1:    true,
			constants.CapabilityXrayAuthorizationV2:    true,
			constants.CapabilityWireGuardPeerUsersV1:   strings.EqualFold(h.xrayMode, "embedded"),
			constants.CapabilityLimiterDeniedV1:        true,
			constants.CapabilityForwardingSpeedLimitV1: strings.EqualFold(h.xrayMode, "embedded"),
		},
	}

	if hostname, err := os.Hostname(); err == nil {
		info["hostname"] = hostname
	}

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		parts := strings.Fields(string(data))
		if len(parts) > 0 {
			info["uptime"] = parts[0]
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		memInfo := make(map[string]string)
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				key := strings.TrimSpace(parts[0])
				value := strings.TrimSpace(parts[1])
				if key == "MemTotal" || key == "MemFree" || key == "MemAvailable" {
					memInfo[key] = value
				}
			}
		}
		info["memory"] = memInfo
	}

	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		info["loadavg"] = strings.TrimSpace(string(data))
	}

	writeJSON(w, http.StatusOK, info)
}

// HandleSystemNICs 列出本机可用于 xray 出站 sendThrough 绑定的网卡地址。
// 只返回地址本身,不含 MAC/路由等额外主机信息。
func (h *ManageHandler) HandleSystemNICs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	nics, err := util.ListNICs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "列举网卡失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"nics":    nics,
	})
}

// ================== 配置文件管理 ==================

// ConfigFileInfo 表示配置文件条目。
type ConfigFileInfo struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

// 处理 xray 配置文件的列表与读写。
func (h *ManageHandler) HandleXrayConfigFiles(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		file := r.URL.Query().Get("file")
		if file != "" {
			h.getXrayConfigFile(w, r, file)
		} else {
			h.listXrayConfigFiles(w, r)
		}
	case http.MethodPut, http.MethodPost:
		h.saveXrayConfigFile(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) listXrayConfigFiles(w http.ResponseWriter, r *http.Request) {
	configDirs := constants.XrayConfigDirPaths

	var files []ConfigFileInfo
	var baseDir string

	for _, dir := range configDirs {
		if _, err := os.Stat(dir); err == nil {
			baseDir = dir
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}

			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				if !strings.HasSuffix(entry.Name(), ".json") {
					continue
				}
				info, err := entry.Info()
				if err != nil {
					continue
				}
				files = append(files, ConfigFileInfo{
					Name:    entry.Name(),
					Path:    filepath.Join(dir, entry.Name()),
					Size:    info.Size(),
					ModTime: info.ModTime().Format(time.RFC3339),
				})
			}
			break
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":  true,
		"base_dir": baseDir,
		"files":    files,
	})
}

func (h *ManageHandler) getXrayConfigFile(w http.ResponseWriter, r *http.Request, file string) {
	file = filepath.Clean(file)

	configDirs := []string{
		constants.XrayConfigDirPaths[0],
		constants.XrayConfigDirPaths[1],
		constants.XrayConfigDirPaths[2],
	}

	var filePath string
	for _, dir := range configDirs {
		candidate := filepath.Join(dir, file)
		if !strings.HasPrefix(candidate, dir) {
			continue
		}
		if _, err := os.Stat(candidate); err == nil {
			filePath = candidate
			break
		}
	}

	if filePath == "" {
		writeError(w, http.StatusNotFound, "File not found")
		return
	}

	content, err := os.ReadFile(filePath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to read file: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"path":    filePath,
		"content": string(content),
	})
}

func (h *ManageHandler) saveXrayConfigFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		File    string `json:"file"`
		Content string `json:"content"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if req.File == "" {
		writeError(w, http.StatusBadRequest, "File name required")
		return
	}

	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Xray config file mutation blocked: "+err.Error())
		return
	}

	req.File = filepath.Base(req.File)
	if !strings.HasSuffix(req.File, ".json") {
		req.File += ".json"
	}

	configDirs := []string{
		constants.XrayConfigDirPaths[0],
		constants.XrayConfigDirPaths[1],
		constants.XrayConfigDirPaths[2],
	}

	var configDir string
	for _, dir := range configDirs {
		if _, err := os.Stat(dir); err == nil {
			configDir = dir
			break
		}
	}

	if configDir == "" {
		configDir = constants.XrayConfigDirPaths[0]
		if err := os.MkdirAll(configDir, 0755); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to create config directory: %v", err))
			return
		}
	}

	filePath := filepath.Join(configDir, req.File)

	if strings.HasSuffix(req.File, ".json") {
		var js json.RawMessage
		if err := json.Unmarshal([]byte(req.Content), &js); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON content")
			return
		}
		if err := embedded.ValidateConfigProtocols([]byte(req.Content)); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if err := os.WriteFile(filePath, []byte(req.Content), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to write file: %v", err))
		return
	}

	log.Printf("[Manage] Xray config file saved: %s", filePath)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "File saved successfully",
		"path":    filePath,
	})
}

// 处理 nginx 配置文件的列表与读写。
func (h *ManageHandler) HandleNginxConfigFiles(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		file := r.URL.Query().Get("file")
		if file != "" {
			h.getNginxConfigFile(w, r, file)
		} else {
			h.listNginxConfigFiles(w, r)
		}
	case http.MethodPut, http.MethodPost:
		if h.rejectExternalNginxMutation(w) {
			return
		}
		h.saveNginxConfigFile(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) listNginxConfigFiles(w http.ResponseWriter, r *http.Request) {
	configDirs := []struct {
		dir         string
		description string
	}{
		{constants.NginxConfigDirPaths[0], "main"},
		{constants.NginxConfigDirPaths[1], "sites-available"},
		{constants.NginxConfigDirPaths[2], "sites-enabled"},
		{constants.NginxConfigDirPaths[3], "conf.d"},
	}

	result := make(map[string][]ConfigFileInfo)

	for _, cd := range configDirs {
		if _, err := os.Stat(cd.dir); err != nil {
			continue
		}
		entries, err := os.ReadDir(cd.dir)
		if err != nil {
			continue
		}

		var files []ConfigFileInfo
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			files = append(files, ConfigFileInfo{
				Name:    entry.Name(),
				Path:    filepath.Join(cd.dir, entry.Name()),
				Size:    info.Size(),
				ModTime: info.ModTime().Format(time.RFC3339),
			})
		}
		result[cd.description] = files
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"files":   result,
	})
}

func (h *ManageHandler) getNginxConfigFile(w http.ResponseWriter, r *http.Request, file string) {
	file = filepath.Clean(file)

	allowedDirs := []string{
		constants.NginxConfigDirPaths[0],
		constants.NginxConfigDirPaths[1],
		constants.NginxConfigDirPaths[2],
		constants.NginxConfigDirPaths[3],
		constants.NginxConfigDirPaths[4],
	}

	var filePath string

	if filepath.IsAbs(file) {
		for _, dir := range allowedDirs {
			if strings.HasPrefix(file, dir) {
				if _, err := os.Stat(file); err == nil {
					filePath = file
					break
				}
			}
		}
	} else {
		for _, dir := range allowedDirs {
			candidate := filepath.Join(dir, file)
			if _, err := os.Stat(candidate); err == nil {
				filePath = candidate
				break
			}
		}
	}

	if filePath == "" {
		writeError(w, http.StatusNotFound, "File not found")
		return
	}

	content, err := os.ReadFile(filePath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to read file: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"path":    filePath,
		"content": string(content),
	})
}

func (h *ManageHandler) saveNginxConfigFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if req.Path == "" {
		writeError(w, http.StatusBadRequest, "File path required")
		return
	}

	req.Path = filepath.Clean(req.Path)

	// 用目录边界判定,而非 strings.HasPrefix —— 后者会把 "/etc/nginx-evil/x" 误判为
	// 在 "/etc/nginx" 之内,造成任意写旁路。
	if !util.PathWithinDirs(req.Path, nginxWriteDirs()) {
		writeError(w, http.StatusForbidden, "Path not allowed")
		return
	}

	var backupPath string
	var backupContent []byte
	hasBackup := false
	if _, err := os.Stat(req.Path); err == nil {
		backupPath = req.Path + ".bak." + time.Now().Format("20060102150405")
		if content, err := os.ReadFile(req.Path); err == nil {
			backupContent = content
			if werr := os.WriteFile(backupPath, content, 0644); werr == nil {
				hasBackup = true
			}
		}
	}

	dir := filepath.Dir(req.Path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to create directory: %v", err))
		return
	}

	if err := os.WriteFile(req.Path, []byte(req.Content), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to write file: %v", err))
		return
	}

	cmd := exec.Command("nginx", "-t")
	output, err := cmd.CombinedOutput()
	if err != nil {
		if hasBackup {
			_ = os.WriteFile(req.Path, backupContent, 0644)
		}
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Invalid nginx config: %s", string(output)))
		return
	}

	log.Printf("[Manage] Nginx config file saved: %s", req.Path)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "File saved successfully",
		"path":    req.Path,
	})
}

// ================== Xray 入站管理 ==================

// InboundRequest 表示入站管理请求。
type InboundRequest struct {
	Action                string                 `json:"action"`
	Inbound               map[string]interface{} `json:"inbound,omitempty"`
	Tag                   string                 `json:"tag,omitempty"`
	MutationID            string                 `json:"mutation_id,omitempty"`
	ExpectedMutationOwner *string                `json:"expected_mutation_owner,omitempty"`
	ExpectedInboundDigest string                 `json:"expected_inbound_digest,omitempty"`
	// 仅 action=add-client/remove-client 使用:要新增 / 匹配移除的单个客户端凭据。
	// add 场景按协议放进 settings.clients(VLESS/VMess/Trojan/Hysteria/Shadowsocks)
	// 或 settings.accounts(SOCKS/HTTP);remove 场景按 matchCredentialMap 同字段匹配。
	Client map[string]interface{} `json:"client,omitempty"`
	// 仅 action=add-sniffing-exclude 使用:幂等追加到 inbound.sniffing.excludeDomains 的域名列表。
	// 典型用途:创建 vless+reality routed outbound 时,把 outbound 的伪装 SNI 加入父 inbound 的
	// sniffing 排除清单,避免 inbound 把伪装 SNI 嗅探成「真实目标」误导路由。
	Domains []string `json:"domains,omitempty"`
}

// 处理入站管理请求。
func (h *ManageHandler) HandleInbounds(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.listInbounds(w, r)
	case http.MethodPost:
		h.manageInbound(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) listInbounds(w http.ResponseWriter, r *http.Request) {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Inbound inventory blocked: "+err.Error())
		return
	}

	// 老 RelayDock / 手写 xray config 里 inbound 可能没 tag,后续主控做 remove+add 时找不到 → 配置里残留旧 inbound 同端口 → xray 启动失败。
	// 不在内存里"虚拟一个 tag",而是直接把生成的 tag 写回到磁盘配置,把脏数据修干净,后续所有 remove/add 都按真实 tag 走。
	// 整个 list 流程现在的"读"步骤会带轻量"写",但只在真的有 inbound 缺 tag 时才真改文件,常规情况无副作用。
	h.promoteInboundTagsToConfig()

	configInbounds := h.getInboundsFromConfig()
	runtimeTags := h.getInboundTagsFromGRPC()
	mergedInbounds := h.mergeInbounds(configInbounds, runtimeTags)
	mutationOwners, err := h.annotateInboundMutationInventoryLocked(mergedInbounds)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to load inbound mutation inventory: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":              true,
		"inbounds":             mergedInbounds,
		"mutation_fence_known": true,
		"mutation_owners":      mutationOwners,
	})
}

// PromoteAllTagsOnStartup agent 启动时调用一次,把缺 tag 的 inbound/outbound 当场写回磁盘,
// 不依赖 listInbounds / listOutbounds 被调用。list 端点里的兜底逻辑保留(防止配置在 agent 启动
// 后被手动改回缺 tag 状态)。
// 同时跑一遍重复 tag 清理 — 给历史残留(主控老代码 race + persistInbound 老 bug 共同造成的
// 同 tag inbound 累加)兜底。
func (h *ManageHandler) PromoteAllTagsOnStartup() {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		log.Printf("[Manage] skip startup Xray config normalization while inbound recovery is pending: %v", err)
		return
	}
	h.promoteInboundTagsToConfig()
	if cfg := h.findXrayConfigPath(); cfg != "" {
		promoteOutboundTagsInFile(cfg)
	}
	h.dedupeXrayConfigTagsOnDisk()
}

// dedupeXrayConfigTagsOnDisk 是绝对兜底:把 xray config 主文件里的同 tag inbound/outbound
// 去重后写回。无论是历史残留还是任何代码路径写入,只要 agent 重启就清干净一次。
// 保留策略:**保留第一份**(早出现的通常是真实业务数据,后面的是 race 累加出来的副本)。
//
//	tag 为空的条目原样保留(可能是 vless reality 模板的中间态;不该出现但不在此处擦除)。
func (h *ManageHandler) dedupeXrayConfigTagsOnDisk() {
	configPath := h.findXrayConfigPath()
	if configPath == "" {
		return
	}
	content, err := os.ReadFile(configPath)
	if err != nil {
		return
	}
	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		return
	}
	inboundsRemoved := dedupeTaggedArrayInPlace(config, "inbounds")
	outboundsRemoved := dedupeTaggedArrayInPlace(config, "outbounds")
	if inboundsRemoved == 0 && outboundsRemoved == 0 {
		return
	}
	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		log.Printf("[Manage] dedupe xray tags: marshal failed: %v", err)
		return
	}
	if err := os.WriteFile(configPath, newContent, 0644); err != nil {
		log.Printf("[Manage] dedupe xray tags: write %s failed: %v", configPath, err)
		return
	}
	log.Printf("[Manage] dedupe xray tags: removed %d duplicate inbound(s) and %d duplicate outbound(s) from %s",
		inboundsRemoved, outboundsRemoved, configPath)
}

// dedupeTaggedArrayInPlace 在 config 里的 `key`(inbounds / outbounds)数组上去重,返回删了几条。
//
// 关键策略:**不丢用户**。同 tag 出现多份时:
//   - inbounds:把每份的 settings.clients(VLESS/VMess/Trojan/Hysteria/Shadowsocks)
//     或 settings.accounts(SOCKS/HTTP)合并去重(按 id/password/auth/user/email 主键),
//     保留第一份的 streamSettings / sniffing / port 等非 client 字段。
//     这样即使 race 产生了两份相同 tag 的 inbound,后写入的 client 不会被擦掉,套餐绑定用户不丢。
//   - outbounds:没有 client 概念,保留第一份(后写的通常是 race 副本)。
//   - 空 tag 项全部保留(模板中间态)。
func dedupeTaggedArrayInPlace(config map[string]interface{}, key string) int {
	arr, ok := config[key].([]interface{})
	if !ok {
		return 0
	}
	type slot struct {
		idx   int                    // 在 kept 里的位置
		first map[string]interface{} // 第一份(我们就地往它里面合并 clients)
	}
	seen := map[string]*slot{}
	kept := arr[:0:0]
	removed := 0
	for _, item := range arr {
		m, ok := item.(map[string]interface{})
		if !ok {
			kept = append(kept, item)
			continue
		}
		tag, _ := m["tag"].(string)
		if tag == "" {
			kept = append(kept, item)
			continue
		}
		if existing, has := seen[tag]; has {
			if key == "inbounds" {
				mergeInboundClients(existing.first, m)
			}
			removed++
			continue
		}
		seen[tag] = &slot{idx: len(kept), first: m}
		kept = append(kept, item)
	}
	if removed > 0 {
		config[key] = kept
	}
	return removed
}

// mergeInboundClients 把 src inbound 的 settings.clients / settings.accounts 并入 dst,
// 按协议主键去重。dst 是 dedupe 后保留的第一份,src 是要丢弃的副本(但其 clients 不能丢)。
func mergeInboundClients(dst, src map[string]interface{}) {
	dstSettings, _ := dst["settings"].(map[string]interface{})
	srcSettings, _ := src["settings"].(map[string]interface{})
	if dstSettings == nil || srcSettings == nil {
		return
	}
	proto, _ := dst["protocol"].(string)
	if p, _ := src["protocol"].(string); p != "" {
		proto = p
	}
	arrKey := ""
	switch strings.ToLower(proto) {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria":
		arrKey = "clients"
	case "anytls", "mieru", "chitanda":
		arrKey = "users"
	case "socks", "http":
		arrKey = "accounts"
	default:
		return
	}
	dstArr, _ := dstSettings[arrKey].([]interface{})
	srcArr, _ := srcSettings[arrKey].([]interface{})
	if len(srcArr) == 0 {
		return
	}
	for _, sc := range srcArr {
		sm, ok := sc.(map[string]interface{})
		if !ok {
			dstArr = append(dstArr, sc)
			continue
		}
		dup := false
		for _, dc := range dstArr {
			if dm, ok := dc.(map[string]interface{}); ok && matchClientCredential(dm, sm, proto) {
				dup = true
				break
			}
		}
		if !dup {
			dstArr = append(dstArr, sc)
		}
	}
	dstSettings[arrKey] = dstArr
	dst["settings"] = dstSettings
}

// promoteInboundTagsToConfig 扫所有 xray 配置(主 config + confdir),
// 把缺 tag 但有 protocol+port 的 inbound 原地补 tag = "<protocol>-<port>",再 marshal 写回原文件。
// 已有 tag 的不动;无 protocol/port 的(异常 inbound)也不动,避免破坏边界情况。
// 失败只记日志不阻塞 — 拿不到 tag 比 RelayDock 直接 panic 要好。
func (h *ManageHandler) promoteInboundTagsToConfig() {
	paths := h.findXrayConfigInfo()
	if paths.ConfigPath != "" {
		promoteInboundTagsInFile(paths.ConfigPath)
	}
	if paths.ConfDir != "" {
		entries, err := os.ReadDir(paths.ConfDir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				continue
			}
			promoteInboundTagsInFile(filepath.Join(paths.ConfDir, e.Name()))
		}
	}
}

// promoteInboundTagsInFile 处理单个 xray 配置 JSON 文件,补 tag 后写回。支持两种结构:
//  1. 完整配置 {"inbounds":[...]}
//  2. 单 inbound 文件 {"protocol":...,"port":...}
func promoteInboundTagsInFile(path string) {
	content, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(content, &raw); err != nil {
		return
	}
	changed := false
	if arr, ok := raw["inbounds"].([]interface{}); ok {
		for i, ib := range arr {
			m, ok := ib.(map[string]interface{})
			if !ok {
				continue
			}
			if promoteOneInboundTag(m) {
				arr[i] = m
				changed = true
			}
		}
		if changed {
			raw["inbounds"] = arr
		}
	} else if _, ok := raw["protocol"].(string); ok {
		if promoteOneInboundTag(raw) {
			changed = true
		}
	}
	if !changed {
		return
	}
	newContent, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		log.Printf("[Manage] promote inbound tags: marshal %s failed: %v", path, err)
		return
	}
	if err := os.WriteFile(path, newContent, 0644); err != nil {
		log.Printf("[Manage] promote inbound tags: write %s failed: %v", path, err)
		return
	}
	log.Printf("[Manage] promote inbound tags: persisted generated tags into %s", path)
}

// promoteOneInboundTag 给单个 inbound map 补 tag。返回 true 表示真的改了。
func promoteOneInboundTag(m map[string]interface{}) bool {
	tag, _ := m["tag"].(string)
	if tag != "" {
		return false
	}
	protocol, _ := m["protocol"].(string)
	if protocol == "" {
		return false
	}
	port := 0
	switch p := m["port"].(type) {
	case float64:
		port = int(p)
	case int:
		port = p
	}
	if port <= 0 {
		return false
	}
	m["tag"] = fmt.Sprintf("%s-%d", protocol, port)
	return true
}

func (h *ManageHandler) getInboundsFromConfig() []map[string]interface{} {
	paths := h.findXrayConfigInfo()
	inbounds := make([]map[string]interface{}, 0)

	// 主配置文件
	if paths.ConfigPath != "" {
		inbounds = append(inbounds, readInboundsFromJSONFile(paths.ConfigPath)...)
	}

	// confdir 下的所有 *.json — xray 启动时 -confdir 会把它们合并进配置,
	// 老版 RelayDock 风格的服务器把每个 inbound 拆成单文件(如 Shadowsocks-25443.json)放这里。
	// 不读 confdir 会导致这些 inbound 在 listInbounds 里只能从 gRPC 拿到 tag 而拿不到 settings/port/protocol,
	// 进而让主控的 sync_inbounds 全部 skip 掉(no settings found)。
	if paths.ConfDir != "" {
		entries, err := os.ReadDir(paths.ConfDir)
		if err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
					continue
				}
				inbounds = append(inbounds, readInboundsFromJSONFile(filepath.Join(paths.ConfDir, e.Name()))...)
			}
		} else {
			log.Printf("[Manage] Failed to read confdir %s: %v", paths.ConfDir, err)
		}
	}

	return inbounds
}

// readInboundsFromJSONFile 读单个 xray 风格 JSON 文件,返回其中 inbounds 数组(可能为空)。
// 支持两种结构:
//  1. 完整 xray 配置:{ "inbounds": [ ... ] }
//  2. 单 inbound 文件:{ "tag": "...", "port": ..., "protocol": ..., "settings": {...} } — 老 RelayDock confdir 常用
func readInboundsFromJSONFile(path string) []map[string]interface{} {
	content, err := os.ReadFile(path)
	if err != nil {
		log.Printf("[Manage] Failed to read %s: %v", path, err)
		return nil
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(content, &raw); err != nil {
		log.Printf("[Manage] Failed to parse %s: %v", path, err)
		return nil
	}

	if arr, ok := raw["inbounds"].([]interface{}); ok {
		result := make([]map[string]interface{}, 0, len(arr))
		for _, ib := range arr {
			if m, ok := ib.(map[string]interface{}); ok {
				result = append(result, m)
			}
		}
		return result
	}

	// 单 inbound 文件 — 用 protocol 字段做判定(xray inbound 必须有 protocol)
	if _, ok := raw["protocol"].(string); ok {
		return []map[string]interface{}{raw}
	}
	return nil
}

func (h *ManageHandler) getInboundTagsFromGRPC() []string {
	apiPort := h.findXrayAPIPort()
	if apiPort == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clients, err := xrpc.New(ctx, constants.LocalhostIP, uint16(apiPort))
	if err != nil {
		log.Printf("[Manage] Failed to connect to Xray gRPC: %v", err)
		return nil
	}
	defer clients.Connection.Close()

	resp, err := clients.Handler.ListInbounds(ctx, &command.ListInboundsRequest{IsOnlyTags: true})
	if err != nil {
		log.Printf("[Manage] Failed to list inbounds via gRPC: %v", err)
		return nil
	}

	tags := make([]string, 0, len(resp.Inbounds))
	for _, ib := range resp.Inbounds {
		// 过滤掉 tag="api" 和空 tag（Xray 内部入站）
		if ib.Tag != "" && ib.Tag != "api" {
			tags = append(tags, ib.Tag)
		}
	}
	return tags
}

func (h *ManageHandler) mergeInbounds(configInbounds []map[string]interface{}, runtimeTags []string) []map[string]interface{} {
	runtimeTagSet := make(map[string]bool)
	for _, tag := range runtimeTags {
		runtimeTagSet[tag] = true
	}

	configTagSet := make(map[string]bool)
	for _, ib := range configInbounds {
		if tag, ok := ib["tag"].(string); ok {
			configTagSet[tag] = true
		}
	}

	result := make([]map[string]interface{}, 0, len(configInbounds)+len(runtimeTags))
	for _, ib := range configInbounds {
		tag, _ := ib["tag"].(string)
		// 跳过 tag="api" 的入站（Xray 内部 API 入站）
		if tag == "api" {
			continue
		}
		ibCopy := make(map[string]interface{})
		for k, v := range ib {
			ibCopy[k] = v
		}
		// 如果 tag 为空，根据协议和端口生成名称
		if tag == "" {
			protocol, _ := ib["protocol"].(string)
			port := 0
			if p, ok := ib["port"].(float64); ok {
				port = int(p)
			} else if p, ok := ib["port"].(int); ok {
				port = p
			}
			if protocol != "" && port > 0 {
				ibCopy["tag"] = fmt.Sprintf("%s-%d", protocol, port)
				ibCopy["_generated_tag"] = true
			}
		}
		if runtimeTagSet[tag] {
			ibCopy["_runtime_status"] = "running"
		} else {
			ibCopy["_runtime_status"] = "not_running"
		}
		ibCopy["_source"] = "config"
		result = append(result, ibCopy)
	}

	for _, tag := range runtimeTags {
		if !configTagSet[tag] {
			result = append(result, map[string]interface{}{
				"tag":             tag,
				"_runtime_status": "running",
				"_source":         "runtime_only",
				"_warning":        "This inbound is not persisted and will be lost on restart",
			})
		}
	}

	return result
}

func (h *ManageHandler) manageInbound(w http.ResponseWriter, r *http.Request) {
	var req InboundRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "add"
	}
	if req.Inbound != nil {
		if protocol, _ := req.Inbound["protocol"].(string); strings.EqualFold(strings.TrimSpace(protocol), "snell") {
			writeError(w, http.StatusBadRequest, "protocol \"snell\" is disabled")
			return
		}
	}

	// 全局串行化 — 见 inboundsMu 字段注释。所有 inbound CRUD(包括新的 add-client / remove-client)
	// 走同一把锁,避免并发请求间的 read-modify-write 撕裂。
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Inbound mutation blocked: "+err.Error())
		return
	}
	if !h.xrayAuthorizedLocked() && action == "add" && strings.TrimSpace(req.MutationID) != "" {
		// A control-plane-owned inbound must not be created into the live
		// runtime while its panel-managed authorization is disabled. Unowned/direct Agent API
		// callers are deliberately left alone so external Xray ownership remains
		// intact.
		writeError(w, http.StatusConflict, "RelayDock-managed inbounds are suspended while this server is not authorized")
		return
	}
	if action == "add" && strings.EqualFold(h.xrayMode, "embedded") && req.Inbound != nil {
		if err := requireWireGuardInboundPeerMappings(req.Inbound); err != nil {
			writeError(w, http.StatusConflict, "wireguard inbound limiter mapping is not durable: "+err.Error())
			return
		}
	}
	if action == "remove" {
		if skipRemove, _, err := h.beginInboundMutationLocked(action, &req); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		} else if skipRemove {
			response := map[string]interface{}{
				"success":    true,
				"message":    "Inbound removal superseded by a newer mutation",
				"superseded": true,
				"changed":    false,
			}
			if req.MutationID != "" {
				response["mutation_id"] = req.MutationID
			}
			writeJSON(w, http.StatusOK, response)
			return
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 新的原子动作:无论 embedded / external 都共享同一份配置文件,实现可以通用化。
	switch action {
	case "add-client", "remove-client":
		h.manageInboundClient(w, ctx, action, &req)
		return
	case "add-sniffing-exclude":
		h.manageInboundSniffingExclude(w, ctx, &req)
		return
	}

	if h.xrayMode == "embedded" && h.embeddedXray != nil {
		h.manageInboundEmbedded(w, ctx, action, &req)
		return
	}

	apiPort := h.findXrayAPIPort()
	if apiPort == 0 {
		writeError(w, http.StatusInternalServerError, "Xray API not available")
		return
	}

	clients, err := xrpc.New(ctx, constants.LocalhostIP, uint16(apiPort))
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to connect to Xray: %v", err))
		return
	}
	defer clients.Connection.Close()

	switch action {
	case "add":
		if req.Inbound == nil {
			writeError(w, http.StatusBadRequest, "Inbound payload is required")
			return
		}
		tag, _ := req.Inbound["tag"].(string)
		tag = strings.TrimSpace(tag)
		if tag == "" {
			writeError(w, http.StatusBadRequest, "Inbound tag is required")
			return
		}
		configPath := h.findXrayConfigPath()
		if configPath == "" {
			writeError(w, http.StatusInternalServerError, "Xray config file not found")
			return
		}
		snapshot, err := captureConfigFile(configPath)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to snapshot Xray config: %v", err))
			return
		}
		original, err := inboundFromSnapshot(snapshot, tag)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		preparedInbound, err := prepareInboundForPersistence(snapshot, req.Inbound)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to prepare inbound: %v", err))
			return
		}
		req.Inbound = preparedInbound

		if err := h.applyInboundAddMutationLocked(&req, configPath, original, func() error {
			// Persist the intended generation first. The mutation WAL can then use
			// the durable config as the recovery authority if the Agent exits before
			// the runtime or firewall phase completes.
			if err := h.persistInboundAtPath(configPath, req.Inbound); err != nil {
				log.Printf("[Manage] Error: Failed to persist inbound to config: %v", err)
				rollbackErr := h.rollbackExternalInboundMutation(configPath, snapshot, tag, original, clients.Handler)
				message := fmt.Sprintf("Failed to persist inbound: %v", err)
				if rollbackErr == nil {
					message += "; runtime, config, and firewall state restored"
				} else {
					message += "; " + rollbackErr.Error()
					return markInboundMutationRollbackUncertain(errors.New(message))
				}
				return errors.New(message)
			}
			if firewallErr := h.reconcileInboundFirewall(); firewallErr != nil {
				rollbackErr := h.rollbackExternalInboundMutation(configPath, snapshot, tag, original, clients.Handler)
				message := fmt.Sprintf("Failed to synchronize inbound firewall: %v", firewallErr)
				if rollbackErr == nil {
					message += "; runtime, config, and firewall state restored"
				} else {
					message += "; " + rollbackErr.Error()
					return markInboundMutationRollbackUncertain(errors.New(message))
				}
				return errors.New(message)
			}
			if err := h.addInbound(ctx, clients.Handler, req.Inbound); err != nil {
				rollbackErr := h.rollbackExternalInboundMutation(configPath, snapshot, tag, original, clients.Handler)
				message := fmt.Sprintf("Failed to add inbound: %v", err)
				if rollbackErr != nil {
					message += "; " + rollbackErr.Error()
					return markInboundMutationRollbackUncertain(errors.New(message))
				}
				return errors.New(message)
			}
			return nil
		}); err != nil {
			status := http.StatusInternalServerError
			var reservationErr *inboundMutationReservationError
			if errors.As(err, &reservationErr) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}

		response := map[string]interface{}{
			"success": true,
			"message": "Inbound added successfully",
		}
		if req.MutationID != "" {
			response["mutation_id"] = req.MutationID
		}
		writeJSON(w, http.StatusOK, response)

	case "remove":
		if req.Tag == "" {
			writeError(w, http.StatusBadRequest, "Tag is required for remove action")
			return
		}
		configPath := h.findXrayConfigPath()
		if configPath == "" {
			writeError(w, http.StatusInternalServerError, "Xray config file not found")
			return
		}
		snapshot, err := captureConfigFile(configPath)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to snapshot Xray config: %v", err))
			return
		}
		original, err := inboundFromSnapshot(snapshot, req.Tag)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		// Only an explicit not-found is idempotent success. A timeout or transport
		// error cannot prove the runtime inbound stopped serving traffic, so do not
		// mutate disk or acknowledge the generation in that case.
		runtimeErr := h.removeInbound(ctx, clients.Handler, req.Tag)
		if runtimeErr != nil && !isMissingInboundError(runtimeErr) {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to remove inbound from runtime: %v", runtimeErr))
			return
		}

		// 从配置文件移除（主流程）
		configErr := h.removeInboundFromConfigAtPath(configPath, req.Tag)
		if configErr != nil {
			log.Printf("[Manage] Warning: Failed to remove inbound from config: %v", configErr)
		}

		if configErr != nil {
			rollbackErr := h.rollbackExternalInboundMutation(configPath, snapshot, req.Tag, original, clients.Handler)
			message := fmt.Sprintf("Failed to remove inbound from config: %v", configErr)
			if runtimeErr != nil {
				message += fmt.Sprintf("; runtime removal: %v", runtimeErr)
			}
			if rollbackErr == nil {
				message += "; runtime, config, and firewall state restored"
			} else {
				message += "; " + rollbackErr.Error()
			}
			writeError(w, http.StatusInternalServerError, message)
			return
		}
		if firewallErr := h.reconcileInboundFirewall(); firewallErr != nil {
			rollbackErr := h.rollbackExternalInboundMutation(configPath, snapshot, req.Tag, original, clients.Handler)
			message := fmt.Sprintf("Failed to synchronize inbound firewall removal: %v", firewallErr)
			if rollbackErr == nil {
				message += "; runtime, config, and firewall state restored"
			} else {
				message += "; " + rollbackErr.Error()
			}
			writeError(w, http.StatusInternalServerError, message)
			return
		}
		if limiterErr := h.clearRemovedWireGuardLimiterState(req.Tag, original); limiterErr != nil {
			rollbackErr := h.rollbackExternalInboundMutation(configPath, snapshot, req.Tag, original, clients.Handler)
			message := fmt.Sprintf("Failed to clear removed WireGuard limiter state: %v", limiterErr)
			if rollbackErr == nil {
				message += "; runtime, config, and firewall state restored"
			} else {
				message += "; " + rollbackErr.Error()
			}
			writeError(w, http.StatusInternalServerError, message)
			return
		}

		// 配置成功时，运行态报错可接受（可能尚未加载）
		if err := h.completeInboundMutationRemovalLocked(req.Tag, req.MutationID); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to persist inbound mutation fence: %v", err))
			return
		}
		response := map[string]interface{}{
			"success": true,
			"message": "Inbound removed successfully",
		}
		if req.MutationID != "" {
			response["mutation_id"] = req.MutationID
		}
		writeJSON(w, http.StatusOK, response)

	default:
		writeError(w, http.StatusBadRequest, "Invalid action. Must be 'add' or 'remove'")
	}
}

func (h *ManageHandler) manageInboundEmbedded(w http.ResponseWriter, ctx context.Context, action string, req *InboundRequest) {
	switch action {
	case "add":
		if req.Inbound == nil {
			writeError(w, http.StatusBadRequest, "Inbound payload is required")
			return
		}
		tag, _ := req.Inbound["tag"].(string)
		tag = strings.TrimSpace(tag)
		if tag == "" {
			writeError(w, http.StatusBadRequest, "Inbound tag is required")
			return
		}
		configPath := h.findXrayConfigPath()
		if configPath == "" {
			writeError(w, http.StatusInternalServerError, "Xray config file not found")
			return
		}
		snapshot, err := captureConfigFile(configPath)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to snapshot Xray config: %v", err))
			return
		}
		original, err := inboundFromSnapshot(snapshot, tag)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		preparedInbound, err := prepareInboundForPersistence(snapshot, req.Inbound)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to prepare inbound: %v", err))
			return
		}
		req.Inbound = preparedInbound

		inboundJSON, err := json.Marshal(req.Inbound)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to marshal inbound: %v", err))
			return
		}
		inboundConfig := &conf.InboundDetourConfig{}
		if err := json.Unmarshal(inboundJSON, inboundConfig); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to parse inbound config: %v", err))
			return
		}
		rawConfig, err := inboundConfig.Build()
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to build inbound config: %v", err))
			return
		}

		if err := h.applyInboundAddMutationLocked(req, configPath, original, func() error {
			if err := h.persistInboundAtPath(configPath, req.Inbound); err != nil {
				log.Printf("[Manage] Error: Failed to persist inbound to config: %v", err)
				rollbackErr := h.rollbackEmbeddedInboundMutation(configPath, snapshot, tag, original)
				message := fmt.Sprintf("Failed to persist inbound: %v", err)
				if rollbackErr == nil {
					message += "; runtime, config, and firewall state restored"
				} else {
					message += "; " + rollbackErr.Error()
					return markInboundMutationRollbackUncertain(errors.New(message))
				}
				return errors.New(message)
			}
			if firewallErr := h.reconcileInboundFirewall(); firewallErr != nil {
				rollbackErr := h.rollbackEmbeddedInboundMutation(configPath, snapshot, tag, original)
				message := fmt.Sprintf("Failed to synchronize inbound firewall: %v", firewallErr)
				if rollbackErr == nil {
					message += "; runtime, config, and firewall state restored"
				} else {
					message += "; " + rollbackErr.Error()
					return markInboundMutationRollbackUncertain(errors.New(message))
				}
				return errors.New(message)
			}
			_ = h.embeddedXray.RemoveInbound(tag)

			if err := h.embeddedXray.AddInbound(rawConfig); err != nil {
				rollbackErr := h.rollbackEmbeddedInboundMutation(configPath, snapshot, tag, original)
				message := fmt.Sprintf("Failed to add inbound: %v", err)
				if rollbackErr != nil {
					message += "; " + rollbackErr.Error()
					return markInboundMutationRollbackUncertain(errors.New(message))
				}
				return errors.New(message)
			}
			return nil
		}); err != nil {
			status := http.StatusInternalServerError
			var reservationErr *inboundMutationReservationError
			if errors.As(err, &reservationErr) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}

		response := map[string]interface{}{
			"success": true,
			"message": "Inbound added successfully",
		}
		if req.MutationID != "" {
			response["mutation_id"] = req.MutationID
		}
		writeJSON(w, http.StatusOK, response)

	case "remove":
		if req.Tag == "" {
			writeError(w, http.StatusBadRequest, "Tag is required for remove action")
			return
		}
		configPath := h.findXrayConfigPath()
		if configPath == "" {
			writeError(w, http.StatusInternalServerError, "Xray config file not found")
			return
		}
		snapshot, err := captureConfigFile(configPath)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to snapshot Xray config: %v", err))
			return
		}
		original, err := inboundFromSnapshot(snapshot, req.Tag)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		runtimeErr := h.embeddedXray.RemoveInbound(req.Tag)
		if runtimeErr != nil && !isMissingInboundError(runtimeErr) {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to remove inbound from runtime: %v", runtimeErr))
			return
		}

		configErr := h.removeInboundFromConfigAtPath(configPath, req.Tag)
		if configErr != nil {
			log.Printf("[Manage] Warning: Failed to remove inbound from config: %v", configErr)
		}

		if configErr != nil {
			rollbackErr := h.rollbackEmbeddedInboundMutation(configPath, snapshot, req.Tag, original)
			message := fmt.Sprintf("Failed to remove inbound from config: %v", configErr)
			if runtimeErr != nil {
				message += fmt.Sprintf("; runtime removal: %v", runtimeErr)
			}
			if rollbackErr == nil {
				message += "; runtime, config, and firewall state restored"
			} else {
				message += "; " + rollbackErr.Error()
			}
			writeError(w, http.StatusInternalServerError, message)
			return
		}
		if firewallErr := h.reconcileInboundFirewall(); firewallErr != nil {
			rollbackErr := h.rollbackEmbeddedInboundMutation(configPath, snapshot, req.Tag, original)
			message := fmt.Sprintf("Failed to synchronize inbound firewall removal: %v", firewallErr)
			if rollbackErr == nil {
				message += "; runtime, config, and firewall state restored"
			} else {
				message += "; " + rollbackErr.Error()
			}
			writeError(w, http.StatusInternalServerError, message)
			return
		}
		if limiterErr := h.clearRemovedWireGuardLimiterState(req.Tag, original); limiterErr != nil {
			rollbackErr := h.rollbackEmbeddedInboundMutation(configPath, snapshot, req.Tag, original)
			message := fmt.Sprintf("Failed to clear removed WireGuard limiter state: %v", limiterErr)
			if rollbackErr == nil {
				message += "; runtime, config, and firewall state restored"
			} else {
				message += "; " + rollbackErr.Error()
			}
			writeError(w, http.StatusInternalServerError, message)
			return
		}

		if err := h.completeInboundMutationRemovalLocked(req.Tag, req.MutationID); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to persist inbound mutation fence: %v", err))
			return
		}
		response := map[string]interface{}{
			"success": true,
			"message": "Inbound removed successfully",
		}
		if req.MutationID != "" {
			response["mutation_id"] = req.MutationID
		}
		writeJSON(w, http.StatusOK, response)

	default:
		writeError(w, http.StatusBadRequest, "Invalid action. Must be 'add' or 'remove'")
	}
}

func (h *ManageHandler) clearRemovedWireGuardLimiterState(tag string, original map[string]interface{}) error {
	protocol, _ := original["protocol"].(string)
	force := strings.EqualFold(strings.TrimSpace(protocol), "wireguard")
	var runtime func() (*limiter.Limiter, error)
	if strings.EqualFold(h.xrayMode, "embedded") && h.embeddedXray != nil {
		runtime = func() (*limiter.Limiter, error) {
			runtimeLimiter := h.embeddedXray.GetLimiter()
			if runtimeLimiter == nil {
				return nil, errors.New("embedded runtime limiter is unavailable")
			}
			return runtimeLimiter, nil
		}
	}
	return limiter.DeleteWireGuardInboundState(tag, force, runtime)
}

// manageInboundClient 在 inboundsMu 锁内原子地新增/移除一个 client。
//
// 主控以前的流程是 GET(取 inbound 快照) → 在自己进程里 append client → POST remove(tag) → POST add(inbound)。
// 跨多个 HTTP 来回,并发时两个用户都基于同一份快照修改 → 后写的覆盖先写的 → 丢 client。
// 把整段操作搬到 agent 这边、由 inboundsMu 串行化,主控只需一次 POST 即可。
//
// 复用现有 manageInbound add/remove 路径作为底层运行时应用,避免重写 xray runtime 调用。
func (h *ManageHandler) manageInboundClient(w http.ResponseWriter, ctx context.Context, action string, req *InboundRequest) {
	if req.Tag == "" {
		writeError(w, http.StatusBadRequest, "tag is required")
		return
	}
	if req.Client == nil {
		writeError(w, http.StatusBadRequest, "client is required")
		return
	}

	configPath := h.findXrayConfigPath()
	if configPath == "" {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}

	snapshot, err := captureConfigFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("read config: %v", err))
		return
	}
	if !snapshot.existed {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}
	var config map[string]interface{}
	if err := json.Unmarshal(snapshot.content, &config); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("parse config: %v", err))
		return
	}

	inbounds, _ := config["inbounds"].([]interface{})
	var target map[string]interface{}
	for _, ib := range inbounds {
		m, ok := ib.(map[string]interface{})
		if !ok {
			continue
		}
		if t, _ := m["tag"].(string); t == req.Tag {
			target = m
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("inbound %s not found", req.Tag))
		return
	}

	protocol, _ := target["protocol"].(string)
	settings, _ := target["settings"].(map[string]interface{})
	if settings == nil {
		settings = map[string]interface{}{}
		target["settings"] = settings
	}

	// 不同协议把客户端凭据放在 settings.clients 或 settings.accounts;协议未知则拒绝。
	var arrKey string
	switch strings.ToLower(protocol) {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria":
		arrKey = "clients"
	case "anytls", "mieru", "chitanda":
		arrKey = "users"
	case "socks", "http":
		arrKey = "accounts"
	case "wireguard":
		arrKey = "peers"
	default:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unsupported protocol: %s", protocol))
		return
	}
	isWireGuard := strings.EqualFold(protocol, "wireguard")
	clientForConfig := req.Client
	var originalInbound map[string]interface{}
	if isWireGuard {
		if !strings.EqualFold(h.xrayMode, "embedded") {
			writeError(w, http.StatusConflict, "wireguard peer users require embedded Xray mode")
			return
		}
		originalInbound, err = inboundFromSnapshot(snapshot, req.Tag)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		peer, err := wireGuardServerPeerFromClient(req.Client)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if action == "add-client" {
			allowedIPs := peer["allowedIPs"].([]string)
			if err := limiter.RequireWireGuardPeerMappings(req.Tag, allowedIPs); err != nil {
				writeError(w, http.StatusConflict, "wireguard peer limiter mapping is not durable: "+err.Error())
				return
			}
		}
		clientForConfig = peer
	}
	arr, _ := settings[arrKey].([]interface{})
	respondClientNoOp := func(message string) {
		// A prior request may have persisted this exact client change while the
		// live HandlerService was unavailable. Reapply the durable inbound on a
		// later idempotent request, but never start or restart Xray to do so.
		if runtimeErr := h.replaceInboundClientRuntime(ctx, req.Tag, target); runtimeErr != nil {
			log.Printf("[Manage] manageInboundClient: no-op runtime reconcile deferred (tag=%s): %v", req.Tag, runtimeErr)
			if isWireGuard {
				rollbackErr := h.rollbackWireGuardClientMutation(configPath, snapshot, req.Tag, originalInbound)
				message := fmt.Sprintf("wireguard peer runtime apply failed: %v", runtimeErr)
				if rollbackErr == nil {
					message += "; prior config and runtime restored"
				} else {
					message += "; " + rollbackErr.Error()
				}
				writeError(w, http.StatusInternalServerError, message)
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success":         true,
				"message":         message + "; runtime apply deferred",
				"runtime_warning": runtimeErr.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": message,
		})
	}

	switch action {
	case "add-client":
		if isShadowsocks2022ChaChaInbound(protocol, settings) {
			writeError(w, http.StatusBadRequest, "Shadowsocks 2022 ChaCha20 requires a dedicated inbound with one key")
			return
		}
		// 幂等:配置无须重写，但仍可尝试把已持久化的定义热同步到
		// 已运行的 Xray。失败只返回 deferred，不改变核心生命周期。
		for _, c := range arr {
			if m, ok := c.(map[string]interface{}); ok && matchClientCredential(m, clientForConfig, protocol) {
				respondClientNoOp("client already present (no-op)")
				return
			}
		}
		arr = append(arr, clientForConfig)
	case "remove-client":
		filtered := arr[:0:0]
		removed := 0
		for _, c := range arr {
			if m, ok := c.(map[string]interface{}); ok && matchClientCredential(m, clientForConfig, protocol) {
				removed++
				continue
			}
			filtered = append(filtered, c)
		}
		if removed == 0 {
			respondClientNoOp("client not found (no-op)")
			return
		}
		arr = filtered
	}
	settings[arrKey] = arr
	target["settings"] = settings

	// 剥掉 enumeration metadata(_generated_tag 等)再写盘,跟主控旧路径同款清理。
	for k := range target {
		if strings.HasPrefix(k, "_") {
			delete(target, k)
		}
	}

	// 写盘前最后一道兜底:把整个 inbounds 数组按 tag 去重。即使前面任何步骤手抖塞进了
	// 重复 tag 的入站,这里会被收掉,xray 永远不会因"同 tag 两份"启动失败。
	dedupeTaggedArrayInPlace(config, "inbounds")
	dedupeTaggedArrayInPlace(config, "outbounds")

	// 原子写文件:tmp + rename。同名旧文件被替换,xray reload 不会读到半截 JSON。
	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("marshal config: %v", err))
		return
	}
	tmp := configPath + ".tmp"
	if err := os.WriteFile(tmp, newContent, 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("write tmp config: %v", err))
		return
	}
	if err := os.Rename(tmp, configPath); err != nil {
		os.Remove(tmp)
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("rename config: %v", err))
		return
	}

	// 运行时应用:remove 旧 inbound + add 新 inbound。在 inboundsMu 内顺序执行,
	// 不会和别的 add/remove 交错。失败也只警告 — 配置文件已经是新版,xray 下次重启就生效。
	if err := h.replaceInboundClientRuntime(ctx, req.Tag, target); err != nil {
		if isWireGuard {
			rollbackErr := h.rollbackWireGuardClientMutation(configPath, snapshot, req.Tag, originalInbound)
			message := fmt.Sprintf("wireguard peer runtime apply failed: %v", err)
			if rollbackErr == nil {
				message += "; prior config and runtime restored"
			} else {
				message += "; " + rollbackErr.Error()
			}
			writeError(w, http.StatusInternalServerError, message)
			return
		}
		log.Printf("[Manage] manageInboundClient: runtime apply failed (tag=%s): %v; config file already updated", req.Tag, err)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":         true,
			"message":         fmt.Sprintf("client %s persisted to config, runtime apply deferred", action),
			"runtime_warning": err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("client %sd", action),
	})
}

// manageInboundSniffingExclude 幂等追加域名到 inbound.sniffing.excludeDomains。
// 典型用途:routed outbound 是 vless+reality 时,把出站伪装 SNI 加到父 inbound 的 sniffing 排除清单,
// 避免 inbound 把伪装 SNI 嗅探成「真实目标」误导路由(用户实际访问的域名被 reality SNI 劫持)。
//
// 行为:
//   - inbound 无 sniffing 字段 → 初始化 {enabled:true, destOverride:["http","tls"], excludeDomains:[]}
//   - inbound 已有 sniffing 但无 excludeDomains 字段 → 创建空数组再追加
//   - 域名已在数组中 → 跳过(幂等);全部域名都已在 → 整轮 no-op,不写盘
//   - 调用方必须持有 inboundsMu(manageInbound 入口已加锁)
func (h *ManageHandler) manageInboundSniffingExclude(w http.ResponseWriter, ctx context.Context, req *InboundRequest) {
	if req.Tag == "" {
		writeError(w, http.StatusBadRequest, "tag is required")
		return
	}
	if len(req.Domains) == 0 {
		writeError(w, http.StatusBadRequest, "domains is required")
		return
	}

	configPath := h.findXrayConfigPath()
	if configPath == "" {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}
	content, err := os.ReadFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("read config: %v", err))
		return
	}
	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("parse config: %v", err))
		return
	}

	inbounds, _ := config["inbounds"].([]interface{})
	var target map[string]interface{}
	for _, ib := range inbounds {
		m, ok := ib.(map[string]interface{})
		if !ok {
			continue
		}
		if t, _ := m["tag"].(string); t == req.Tag {
			target = m
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("inbound %s not found", req.Tag))
		return
	}

	sniffing, _ := target["sniffing"].(map[string]interface{})
	if sniffing == nil {
		sniffing = map[string]interface{}{
			"enabled":      true,
			"destOverride": []interface{}{"http", "tls"},
		}
	}
	rawExcludes, _ := sniffing["excludeDomains"].([]interface{})
	existing := make(map[string]bool, len(rawExcludes))
	for _, v := range rawExcludes {
		if s, ok := v.(string); ok {
			existing[s] = true
		}
	}
	added := 0
	for _, d := range req.Domains {
		d = strings.TrimSpace(d)
		if d == "" || existing[d] {
			continue
		}
		rawExcludes = append(rawExcludes, d)
		existing[d] = true
		added++
	}
	if added == 0 {
		// The durable configuration already contains the requested excludes.
		// Retry only the hot replacement so a prior deferred request can recover
		// after the operator starts Xray, without creating an implicit restart.
		if runtimeErr := h.replaceRuntimeInbound(ctx, req.Tag, target); runtimeErr != nil {
			log.Printf("[Manage] manageInboundSniffingExclude: no-op runtime reconcile deferred (tag=%s): %v", req.Tag, runtimeErr)
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success":         true,
				"message":         "all domains already present (no-op); runtime apply deferred",
				"runtime_warning": runtimeErr.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "all domains already present (no-op)",
		})
		return
	}
	sniffing["excludeDomains"] = rawExcludes
	target["sniffing"] = sniffing

	// 写盘前剥掉 enumeration metadata,跟 manageInboundClient 同款清理
	for k := range target {
		if strings.HasPrefix(k, "_") {
			delete(target, k)
		}
	}
	dedupeTaggedArrayInPlace(config, "inbounds")
	dedupeTaggedArrayInPlace(config, "outbounds")

	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("marshal config: %v", err))
		return
	}
	tmp := configPath + ".tmp"
	if err := os.WriteFile(tmp, newContent, 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("write tmp config: %v", err))
		return
	}
	if err := os.Rename(tmp, configPath); err != nil {
		os.Remove(tmp)
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("rename config: %v", err))
		return
	}

	// 运行时应用:sniffing 改动跟 client 增删一样,需重装 inbound 才能生效
	if err := h.replaceRuntimeInbound(ctx, req.Tag, target); err != nil {
		log.Printf("[Manage] manageInboundSniffingExclude: runtime apply failed (tag=%s): %v; config file already updated", req.Tag, err)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":         true,
			"message":         fmt.Sprintf("added %d domain(s) to sniffing.excludeDomains, runtime apply deferred", added),
			"runtime_warning": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("added %d domain(s) to sniffing.excludeDomains", added),
	})
}

// replaceRuntimeInbound 在 xray 运行态把 tag 对应的 inbound 替换成 newInbound。
// embedded 模式走内嵌 RemoveInbound + AddInbound;外置模式走 HandlerService gRPC。
// 调用方必须已经持有 inboundsMu。
func (h *ManageHandler) replaceRuntimeInbound(ctx context.Context, tag string, newInbound map[string]interface{}) error {
	if !h.xrayAuthorizedLocked() {
		// Several legacy mutation paths call this helper directly. Load the
		// sidecar here as well as at their HTTP entrypoint so none of them can
		// accidentally resurrect a fenced inbound while authorization is off.
		if err := h.loadInboundMutationFencesLocked(); err != nil {
			return fmt.Errorf("load managed inbound ownership: %w", err)
		}
		if h.isManagedInboundTagLocked(tag) {
			// Keep the durable config current, but do not let a client/routing
			// edit resurrect a suspended RelayDock inbound. Authorization
			// reconciliation will add it back after the control plane grants a
			// slot again.
			log.Printf("[Manage] Deferred runtime replacement of unauthorized managed inbound %s", tag)
			return nil
		}
	}
	if strings.EqualFold(h.xrayMode, "embedded") {
		if err := requireWireGuardInboundPeerMappings(newInbound); err != nil {
			return fmt.Errorf("replace WireGuard inbound %s: limiter mapping is not durable: %w", tag, err)
		}
	}
	if h.xrayMode == "embedded" && h.embeddedXray != nil {
		rawConfig, err := buildRuntimeInboundConfig(newInbound)
		if err != nil {
			return err
		}
		_ = h.embeddedXray.RemoveInbound(tag) // 不存在不算错
		return h.embeddedXray.AddInbound(rawConfig)
	}

	apiPort := h.findXrayAPIPort()
	if apiPort == 0 {
		return fmt.Errorf("xray API port not found")
	}
	clients, err := xrpc.New(ctx, constants.LocalhostIP, uint16(apiPort))
	if err != nil {
		return fmt.Errorf("connect xray: %w", err)
	}
	defer clients.Connection.Close()
	_ = h.removeInbound(ctx, clients.Handler, tag)
	return h.addInbound(ctx, clients.Handler, newInbound)
}

func (h *ManageHandler) replaceInboundClientRuntime(ctx context.Context, tag string, inbound map[string]interface{}) error {
	if h.inboundClientRuntimeReplace != nil {
		return h.inboundClientRuntimeReplace(ctx, tag, inbound)
	}
	return h.replaceRuntimeInbound(ctx, tag, inbound)
}

func (h *ManageHandler) rollbackWireGuardClientMutation(
	configPath string,
	snapshot configFileSnapshot,
	tag string,
	original map[string]interface{},
) error {
	var failures []string
	if err := restoreConfigFile(configPath, snapshot); err != nil {
		failures = append(failures, "config rollback failed: "+err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var runtimeErr error
	if original != nil {
		runtimeErr = h.replaceInboundClientRuntime(ctx, tag, original)
	} else {
		runtimeErr = h.removeRuntimeInboundForRecovery(ctx, tag)
	}
	if runtimeErr != nil && !isMissingInboundError(runtimeErr) {
		failures = append(failures, "runtime rollback failed: "+runtimeErr.Error())
	}
	if len(failures) != 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

// removeRuntimeInboundForRecovery removes the durable absence of an inbound
// from the live runtime. Only an explicit not-found is an idempotent success;
// transport and timeout failures leave the mutation pending and fail closed.
func (h *ManageHandler) removeRuntimeInboundForRecovery(ctx context.Context, tag string) error {
	if h.xrayMode == "embedded" && h.embeddedXray != nil {
		err := h.embeddedXray.RemoveInbound(tag)
		if err != nil && !isMissingInboundError(err) {
			return err
		}
		return nil
	}

	apiPort := h.findXrayAPIPort()
	if apiPort == 0 {
		return fmt.Errorf("xray API port not found")
	}
	clients, err := xrpc.New(ctx, constants.LocalhostIP, uint16(apiPort))
	if err != nil {
		return fmt.Errorf("connect xray: %w", err)
	}
	defer clients.Connection.Close()
	if err := h.removeInbound(ctx, clients.Handler, tag); err != nil && !isMissingInboundError(err) {
		return err
	}
	return nil
}

// matchClientCredential 按协议字段比对两个 client/account 是否同一身份。
// 优先看协议主键(id/password/auth/user),其次回退到 email — 路由出站清理子账号时,
// 主控只持有 email,没有完整凭据,需要这条 email 回退路径。
// 主键和 email 任一字段在两侧都非空且相等即视为命中。
func matchClientCredential(a, b map[string]interface{}, protocol string) bool {
	bothNonEmptyEq := func(k string) bool {
		av := fmt.Sprint(a[k])
		bv := fmt.Sprint(b[k])
		if av == "" || av == "<nil>" || bv == "" || bv == "<nil>" {
			return false
		}
		return av == bv
	}
	hasNonEmpty := func(m map[string]interface{}, k string) bool {
		v := fmt.Sprint(m[k])
		return v != "" && v != "<nil>"
	}
	var primaryKey string
	switch strings.ToLower(protocol) {
	case "vless", "vmess":
		primaryKey = "id"
	case "trojan", "shadowsocks", "anytls":
		primaryKey = "password"
	case "mieru":
		primaryKey = "username"
	case "chitanda":
		primaryKey = "psk"
	case "hysteria":
		primaryKey = "auth"
	case "socks", "http":
		primaryKey = "user"
	case "wireguard":
		return bothNonEmptyEq("publicKey")
	}
	// 双方都带 primary key(完整凭据) → 只看 primary key,**不** fallback email。
	// 同一 inbound 上多 client 共享 email 是合法场景(per-user 套餐绑定多客户端),
	// 老版本 email fallback 在这里会把 id 不同但 email 同的两个 client 误判为同一个,
	// add-client 时直接 no-op,新加的 client 永远进不去。
	if primaryKey != "" && hasNonEmpty(a, primaryKey) && hasNonEmpty(b, primaryKey) {
		return bothNonEmptyEq(primaryKey)
	}
	// 任一方缺 primary key — 典型是主控 removeClientFromInbound 只传 {email: ...}
	// 这种"按 email 删 client"路径需要保留,降级用 email 匹配。
	return bothNonEmptyEq("email")
}

func wireGuardServerPeerFromClient(client map[string]interface{}) (map[string]interface{}, error) {
	publicKey, ok := client["publicKey"].(string)
	publicKey = strings.TrimSpace(publicKey)
	if !ok || !validWireGuardPeerKey(publicKey) {
		return nil, fmt.Errorf("wireguard peer publicKey must be a 32-byte hexadecimal or base64 key")
	}
	allowedIPs, err := canonicalWireGuardPeerAllowedIPs(client["allowedIPs"])
	if err != nil {
		return nil, err
	}
	peer := map[string]interface{}{
		"publicKey":  publicKey,
		"allowedIPs": allowedIPs,
	}
	if rawPreSharedKey, exists := client["preSharedKey"]; exists {
		preSharedKey, stringValue := rawPreSharedKey.(string)
		preSharedKey = strings.TrimSpace(preSharedKey)
		if !stringValue || !validWireGuardPeerKey(preSharedKey) {
			return nil, fmt.Errorf("wireguard peer preSharedKey must be a 32-byte hexadecimal or base64 key")
		}
		peer["preSharedKey"] = preSharedKey
	}
	if rawKeepAlive, exists := client["keepAlive"]; exists {
		keepAlive, err := canonicalWireGuardPeerKeepAlive(rawKeepAlive)
		if err != nil {
			return nil, err
		}
		peer["keepAlive"] = keepAlive
	}
	return peer, nil
}

func requireWireGuardInboundPeerMappings(inbound map[string]interface{}) error {
	protocol, _ := inbound["protocol"].(string)
	if !strings.EqualFold(strings.TrimSpace(protocol), "wireguard") {
		return nil
	}
	tag, _ := inbound["tag"].(string)
	tag = strings.TrimSpace(tag)
	settings, _ := inbound["settings"].(map[string]interface{})
	if settings == nil {
		return errors.New("wireguard inbound settings are required")
	}
	peers, _ := settings["peers"].([]interface{})
	if len(peers) == 0 {
		return nil
	}
	allowedIPs := make([]string, 0, len(peers))
	for _, item := range peers {
		peer, ok := item.(map[string]interface{})
		if !ok {
			return errors.New("wireguard inbound peers must be objects")
		}
		sanitized, err := wireGuardServerPeerFromClient(peer)
		if err != nil {
			return err
		}
		allowedIPs = append(allowedIPs, sanitized["allowedIPs"].([]string)...)
	}
	return limiter.RequireWireGuardPeerMappings(tag, allowedIPs)
}

func validWireGuardPeerKey(value string) bool {
	if strings.IndexAny(value, " \t\r\n") >= 0 {
		return false
	}
	if len(value) == 64 {
		decoded, err := hex.DecodeString(value)
		return err == nil && len(decoded) == 32
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding.Strict(),
		base64.RawStdEncoding.Strict(),
		base64.URLEncoding.Strict(),
		base64.RawURLEncoding.Strict(),
	} {
		decoded, err := encoding.DecodeString(value)
		if err == nil && len(decoded) == 32 {
			return true
		}
	}
	return false
}

func canonicalWireGuardPeerAllowedIPs(value interface{}) ([]string, error) {
	var raw []interface{}
	switch values := value.(type) {
	case []interface{}:
		raw = values
	case []string:
		raw = make([]interface{}, len(values))
		for i := range values {
			raw[i] = values[i]
		}
	default:
		return nil, fmt.Errorf("wireguard peer allowedIPs must be a non-empty array of host prefixes")
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("wireguard peer allowedIPs must be a non-empty array of host prefixes")
	}

	result := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		value, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("wireguard peer allowedIPs entries must be strings")
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || !prefix.IsValid() || prefix.Bits() != prefix.Addr().BitLen() {
			return nil, fmt.Errorf("wireguard peer allowedIP %q must be an IPv4 /32 or IPv6 /128 host prefix", value)
		}
		canonical := prefix.String()
		if _, duplicate := seen[canonical]; duplicate {
			return nil, fmt.Errorf("wireguard peer allowedIP %q is duplicated", canonical)
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	return result, nil
}

func canonicalWireGuardPeerKeepAlive(value interface{}) (uint32, error) {
	number := reflect.ValueOf(value)
	if !number.IsValid() {
		return 0, fmt.Errorf("wireguard peer keepAlive must be an integer between 0 and 65535")
	}
	var integer uint64
	switch number.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if number.Int() < 0 {
			return 0, fmt.Errorf("wireguard peer keepAlive must be an integer between 0 and 65535")
		}
		integer = uint64(number.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		integer = number.Uint()
	case reflect.Float32, reflect.Float64:
		floating := number.Float()
		if floating < 0 || floating > 65535 || math.Trunc(floating) != floating {
			return 0, fmt.Errorf("wireguard peer keepAlive must be an integer between 0 and 65535")
		}
		integer = uint64(floating)
	default:
		return 0, fmt.Errorf("wireguard peer keepAlive must be an integer between 0 and 65535")
	}
	if integer > 65535 {
		return 0, fmt.Errorf("wireguard peer keepAlive must be an integer between 0 and 65535")
	}
	return uint32(integer), nil
}

// ================== Xray 出站管理 ==================

// OutboundRequest 表示出站管理请求。
type OutboundRequest struct {
	Action   string                 `json:"action"`
	Outbound map[string]interface{} `json:"outbound,omitempty"`
	Tag      string                 `json:"tag,omitempty"`
	// reorder action 专用:按此顺序在 xray config 文件层重排 outbounds 数组。
	// 数组首条 = xray 「无规则命中时的默认出站」,排序直接影响这条语义。
	// 运行时 xray 按 tag 命中 routing rule,数组顺序对路由本身无影响,故 reorder 不需要 xray Handler API 改动。
	Tags []string `json:"tags,omitempty"`
}

// 处理出站管理请求。
func (h *ManageHandler) HandleOutbounds(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.listOutbounds(w, r)
	case http.MethodPost:
		h.manageOutbound(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) listOutbounds(w http.ResponseWriter, r *http.Request) {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Outbound inventory blocked: "+err.Error())
		return
	}

	configPath := h.findXrayConfigPath()
	if configPath == "" {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}

	// 同 listInbounds:把缺 tag 的 outbound 补 tag 写回磁盘,避免主控做 remove+add 因找不到 tag 留下重复 outbound。
	promoteOutboundTagsInFile(configPath)

	content, err := os.ReadFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to read config: %v", err))
		return
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to parse config: %v", err))
		return
	}

	outbounds, _ := config["outbounds"].([]interface{})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":   true,
		"outbounds": outbounds,
	})
}

// promoteOutboundTagsInFile 处理 xray 主配置里 outbound 缺 tag 的情况。
// 与 inbound 不同,outbound 没有 port 概念,落地 tag 用 `<protocol>-<index>`,index 是它在 outbounds 数组里的位置。
// 主要兜底场景:freedom/blackhole 等内置 outbound 用户可能手动添加时漏写 tag。
func promoteOutboundTagsInFile(configPath string) {
	content, err := os.ReadFile(configPath)
	if err != nil {
		return
	}
	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		return
	}
	arr, ok := config["outbounds"].([]interface{})
	if !ok {
		return
	}
	changed := false
	for i, ob := range arr {
		m, ok := ob.(map[string]interface{})
		if !ok {
			continue
		}
		if tag, _ := m["tag"].(string); tag != "" {
			continue
		}
		protocol, _ := m["protocol"].(string)
		if protocol == "" {
			continue
		}
		m["tag"] = fmt.Sprintf("%s-%d", protocol, i)
		arr[i] = m
		changed = true
	}
	if !changed {
		return
	}
	config["outbounds"] = arr
	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		log.Printf("[Manage] promote outbound tags: marshal %s failed: %v", configPath, err)
		return
	}
	if err := os.WriteFile(configPath, newContent, 0644); err != nil {
		log.Printf("[Manage] promote outbound tags: write %s failed: %v", configPath, err)
		return
	}
	log.Printf("[Manage] promote outbound tags: persisted generated tags into %s", configPath)
}

func (h *ManageHandler) manageOutbound(w http.ResponseWriter, r *http.Request) {
	var req OutboundRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "add"
	}

	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Outbound mutation blocked: "+err.Error())
		return
	}

	apiPort := h.findXrayAPIPort()
	if apiPort == 0 {
		writeError(w, http.StatusInternalServerError, "Xray API not available")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	clients, err := xrpc.New(ctx, constants.LocalhostIP, uint16(apiPort))
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to connect to Xray: %v", err))
		return
	}
	defer clients.Connection.Close()

	switch action {
	case "add":
		if req.Outbound == nil {
			writeError(w, http.StatusBadRequest, "Outbound payload is required")
			return
		}

		if err := h.addOutbound(ctx, clients.Handler, req.Outbound); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to add outbound: %v", err))
			return
		}

		if err := h.persistOutbound(req.Outbound); err != nil {
			log.Printf("[Manage] Warning: Failed to persist outbound to config: %v", err)
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Outbound added successfully",
		})

	case "remove":
		if req.Tag == "" {
			writeError(w, http.StatusBadRequest, "Tag is required for remove action")
			return
		}

		if err := h.removeOutbound(ctx, clients.Handler, req.Tag); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to remove outbound: %v", err))
			return
		}

		if err := h.removeOutboundFromConfig(req.Tag); err != nil {
			log.Printf("[Manage] Warning: Failed to remove outbound from config: %v", err)
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Outbound removed successfully",
		})

	case "update":
		// 更新 = 在 xray 运行时 remove + add(顺序不影响 routing 命中,xray 按 tag 查);
		// 持久化时按原 index 替换,保留它在 config 文件里的位置 — 这样前端列表不再被甩到末尾。
		if req.Outbound == nil {
			writeError(w, http.StatusBadRequest, "Outbound payload is required for update action")
			return
		}
		newTag, _ := req.Outbound["tag"].(string)
		if newTag == "" {
			writeError(w, http.StatusBadRequest, "Outbound tag is required for update action")
			return
		}
		// req.Tag 可选:旧 tag(若改名),为空表示 tag 没变,直接按 newTag 找位置
		oldTag := req.Tag
		if oldTag == "" {
			oldTag = newTag
		}
		if err := h.removeOutbound(ctx, clients.Handler, oldTag); err != nil {
			log.Printf("[Manage] update: remove old %q failed (continuing to add new): %v", oldTag, err)
		}
		if err := h.addOutbound(ctx, clients.Handler, req.Outbound); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to add updated outbound: %v", err))
			return
		}
		if err := h.replaceOutboundInConfig(oldTag, req.Outbound); err != nil {
			log.Printf("[Manage] Warning: Failed to replace outbound in config: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Outbound updated successfully",
		})

	case "reorder":
		// 按 req.Tags 顺序重排 outbounds 数组 — 只动 config 文件,不调 xray Handler API
		// (xray 运行时不依赖数组顺序;但加载配置时数组首条作为默认出站,所以重启 xray 才能让新默认生效)。
		// 不在 tags 中的 outbound 保持原相对顺序追加在末尾;tags 中找不到对应 outbound 的项跳过。
		if len(req.Tags) == 0 {
			writeError(w, http.StatusBadRequest, "tags is required for reorder action")
			return
		}
		configPath := h.findXrayConfigPath()
		if configPath == "" {
			writeError(w, http.StatusNotFound, "Xray config not found")
			return
		}
		promoteOutboundTagsInFile(configPath)
		content, err := os.ReadFile(configPath)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("read config: %v", err))
			return
		}
		var config map[string]interface{}
		if err := json.Unmarshal(content, &config); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("parse config: %v", err))
			return
		}
		obArr, _ := config["outbounds"].([]interface{})
		// tag → 该 tag 的所有原始索引(队列)。tag 可能重复(如多个 warp-v4),用队列按出现顺序消费,
		// 才能正确重排;旧实现 map[string]int 只留最后一个,重复 tag 会串位/丢位。
		indicesByTag := make(map[string][]int, len(obArr))
		for i, ob := range obArr {
			m, ok := ob.(map[string]interface{})
			if !ok {
				continue
			}
			if tag, _ := m["tag"].(string); tag != "" {
				indicesByTag[tag] = append(indicesByTag[tag], i)
			}
		}
		used := make(map[int]bool, len(obArr))
		reordered := make([]interface{}, 0, len(obArr))
		for _, tag := range req.Tags {
			// 取该 tag 队列里第一个未用的索引(重复 tag 按 req.Tags 出现顺序依次对应)
			for len(indicesByTag[tag]) > 0 {
				i := indicesByTag[tag][0]
				indicesByTag[tag] = indicesByTag[tag][1:]
				if !used[i] {
					reordered = append(reordered, obArr[i])
					used[i] = true
					break
				}
			}
		}
		// 保留未在 tags 中的 outbound,按原相对顺序追加
		for i, ob := range obArr {
			if !used[i] {
				reordered = append(reordered, ob)
			}
		}
		config["outbounds"] = reordered
		newContent, err := json.MarshalIndent(config, "", "  ")
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("marshal config: %v", err))
			return
		}
		if err := os.WriteFile(configPath, newContent, 0644); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("write config: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Outbounds reordered",
		})

	default:
		writeError(w, http.StatusBadRequest, "Invalid action. Must be 'add', 'remove', 'update' or 'reorder'")
	}
}

// ================== Xray 路由管理 ==================

// RoutingRequest 表示路由管理请求。
type RoutingRequest struct {
	Action  string                 `json:"action"`
	Routing map[string]interface{} `json:"routing,omitempty"`
	Rule    map[string]interface{} `json:"rule,omitempty"`
	Index   int                    `json:"index,omitempty"`
	// 负载均衡 leastPing/leastLoad 需要的 xray 顶层观测站配置(routing.balancers 已随 Routing 透传)。
	// RawMessage 三态:缺失=保持不变;JSON null=清除该观测站;对象=写入。
	Observatory      json.RawMessage `json:"observatory,omitempty"`
	BurstObservatory json.RawMessage `json:"burstObservatory,omitempty"`
	// add_user_to_rule / remove_user_from_rule:按 marktag 定位 routing rule,增删 rule.user[] 中的 email
	Marktag   string `json:"marktag,omitempty"`
	UserEmail string `json:"user_email,omitempty"`
	// NoRestart=true 时 manageRouting 改完 config 不自动重启 xray。批量场景里主控会在循环末尾
	// 自己统一重启所有受影响服务器,agent 不需要为每条路由变更都重启一次 — N 个路由出站节点串
	// 行重启能省下 N×(1~3s),套餐绑用户感知最直接。
	NoRestart bool `json:"no_restart,omitempty"`
}

// 处理路由管理请求。
func (h *ManageHandler) HandleRouting(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.getRouting(w, r)
	case http.MethodPost:
		h.manageRouting(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) getRouting(w http.ResponseWriter, r *http.Request) {
	configPath := h.findXrayConfigPath()
	if configPath == "" {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}

	content, err := os.ReadFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to read config: %v", err))
		return
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to parse config: %v", err))
		return
	}

	routing, _ := config["routing"].(map[string]interface{})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"routing": routing,
	})
}

// applyObservatory 按 RawMessage 三态把顶层 observatory/burstObservatory 写入/删除/保持。
func applyObservatory(config map[string]interface{}, key string, raw json.RawMessage) {
	if len(raw) == 0 {
		return // 缺失:保持不变
	}
	if string(raw) == "null" {
		delete(config, key) // 显式清除
		return
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(raw, &obj); err == nil {
		config[key] = obj
	}
}

func isRoutingServiceUnavailableError(err error) bool {
	if err == nil {
		return false
	}
	if st, ok := status.FromError(err); ok && st.Code() == codes.Unimplemented {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "unknown service xray.app.router.command.RoutingService") ||
		strings.Contains(msg, "code = Unimplemented")
}

func ensureAPIRoutingService(config map[string]interface{}) bool {
	if config == nil {
		return false
	}
	apiCfg, ok := config["api"].(map[string]interface{})
	if !ok || apiCfg == nil {
		return false
	}
	var services []interface{}
	switch raw := apiCfg["services"].(type) {
	case []interface{}:
		services = raw
	case []string:
		services = make([]interface{}, 0, len(raw))
		for _, item := range raw {
			services = append(services, item)
		}
	}
	for _, item := range services {
		if s, ok := item.(string); ok && strings.EqualFold(strings.TrimSpace(s), "RoutingService") {
			return false
		}
	}
	apiCfg["services"] = append(services, "RoutingService")
	return true
}

func applyRoutingRulesHot(ctx context.Context, routingClient routercommand.RoutingServiceClient, routing map[string]interface{}) error {
	raw, err := json.Marshal(routing)
	if err != nil {
		return fmt.Errorf("marshal routing config: %w", err)
	}
	var routingConfig conf.RouterConfig
	if err := json.Unmarshal(raw, &routingConfig); err != nil {
		return fmt.Errorf("decode routing config: %w", err)
	}
	built, err := routingConfig.Build()
	if err != nil {
		return fmt.Errorf("build routing config: %w", err)
	}
	return applyBuiltRoutingConfigHot(ctx, routingClient, built, defaultXrayRoutingAddRuleMaxBytes)
}

func (h *ManageHandler) manageRouting(w http.ResponseWriter, r *http.Request) {
	var req RoutingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "set"
	}

	// inboundsMu 实际是"整个 xray config 文件"的锁。manageRouting 也读改写同一个文件,
	// 不上锁会跟并发的 manageInbound / manageInboundClient race:
	//   T1: add-client 加锁 → 读 config → 加 client → 写回 → 释放
	//   T2: manageRouting 已读到 T1 之前的旧 config → 改 routing → 写回 → 把 T1 加的 client 擦掉
	// 路由出站场景特别明显(routed 节点 = add-client + add_user_to_rule 紧挨着),
	// 主控并发绑多个用户时该 race 概率随节点数线性放大。
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Routing mutation blocked: "+err.Error())
		return
	}

	configPath := h.findXrayConfigPath()
	if configPath == "" {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}

	content, err := os.ReadFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to read config: %v", err))
		return
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to parse config: %v", err))
		return
	}
	originalRouting, _ := config["routing"].(map[string]interface{})
	if originalRouting == nil {
		originalRouting = map[string]interface{}{}
	}
	hotReplace := action == "set_hot"

	switch action {
	case "set", "set_hot":
		if req.Routing == nil {
			writeError(w, http.StatusBadRequest, "Routing config is required")
			return
		}
		if hotReplace && (len(req.Observatory) != 0 || len(req.BurstObservatory) != 0) {
			writeError(w, http.StatusBadRequest, "set_hot only replaces routing rules")
			return
		}
		config["routing"] = req.Routing
		// 负载均衡 leastPing/leastLoad 的顶层观测站:对象=写入,JSON null=删除,缺失=不动。
		if !hotReplace {
			applyObservatory(config, "observatory", req.Observatory)
			applyObservatory(config, "burstObservatory", req.BurstObservatory)
		}

	case "add_rule":
		if req.Rule == nil {
			writeError(w, http.StatusBadRequest, "Rule is required")
			return
		}
		routing, _ := config["routing"].(map[string]interface{})
		if routing == nil {
			routing = map[string]interface{}{}
		}
		rules, _ := routing["rules"].([]interface{})
		// 按 marktag 智能插入:1 user routed → 2 admin routed → 3 家宽/测速 warp → 4 其他。
		// 同优先级内新规则居前;不重排现有规则(只决定新 rule 落点)。
		newP := ClassifyRulePriority(req.Rule)
		insertAt := len(rules)
		for i, r := range rules {
			rm, ok := r.(map[string]interface{})
			if !ok {
				continue
			}
			if ClassifyRulePriority(rm) >= newP {
				insertAt = i
				break
			}
		}
		rules = append(rules[:insertAt], append([]interface{}{req.Rule}, rules[insertAt:]...)...)
		routing["rules"] = rules
		config["routing"] = routing

	case "remove_rule":
		routing, _ := config["routing"].(map[string]interface{})
		if routing == nil {
			writeError(w, http.StatusBadRequest, "No routing config found")
			return
		}
		rules, _ := routing["rules"].([]interface{})
		if req.Index < 0 || req.Index >= len(rules) {
			writeError(w, http.StatusBadRequest, "Invalid rule index")
			return
		}
		rules = append(rules[:req.Index], rules[req.Index+1:]...)
		routing["rules"] = rules
		config["routing"] = routing

	case "add_user_to_rule", "remove_user_from_rule":
		// 按 marktag 定位 rule,增删其 user[] 数组里的 email。
		// 主控用于 routed 节点的 routing rule 动态维护:套餐绑/退用户时不重建整条 rule,只改 user[]。
		if strings.TrimSpace(req.Marktag) == "" || strings.TrimSpace(req.UserEmail) == "" {
			writeError(w, http.StatusBadRequest, "marktag and user_email are required")
			return
		}
		routing, _ := config["routing"].(map[string]interface{})
		if routing == nil {
			writeError(w, http.StatusBadRequest, "No routing config found")
			return
		}
		rules, _ := routing["rules"].([]interface{})
		matched := -1
		for i, rule := range rules {
			rm, ok := rule.(map[string]interface{})
			if !ok {
				continue
			}
			if tag, _ := rm["marktag"].(string); tag == req.Marktag {
				matched = i
				break
			}
		}
		if matched < 0 {
			writeError(w, http.StatusNotFound, fmt.Sprintf("Rule with marktag=%s not found", req.Marktag))
			return
		}
		rule := rules[matched].(map[string]interface{})
		// user 字段可能不存在或为 nil
		users := []interface{}{}
		if existing, ok := rule["user"].([]interface{}); ok {
			users = existing
		}
		if action == "add_user_to_rule" {
			// 去重 append
			present := false
			for _, u := range users {
				if s, _ := u.(string); s == req.UserEmail {
					present = true
					break
				}
			}
			if !present {
				users = append(users, req.UserEmail)
			}
		} else {
			// remove
			filtered := users[:0]
			for _, u := range users {
				if s, _ := u.(string); s != req.UserEmail {
					filtered = append(filtered, u)
				}
			}
			users = filtered
			// 主控约定:routed 节点的 admin 占位 user 始终保留,所以这里**不会**出现空 user 数组的合法情况;
			// 但万一被外部清空,这里不主动删 rule,保留给主控决定(防止误删)。
		}
		rule["user"] = users
		rules[matched] = rule
		routing["rules"] = rules
		config["routing"] = routing

	default:
		writeError(w, http.StatusBadRequest, "Invalid action")
		return
	}

	if hotReplace {
		status := h.currentXrayStatusLocked()
		if status == nil || !status.Running {
			newContent, err := json.MarshalIndent(config, "", "  ")
			if err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to marshal config: %v", err))
				return
			}
			if err := writeXrayConfigAtomic(configPath, newContent); err != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to persist routing config: %v", err))
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success":         true,
				"runtime_applied": false,
				"message":         "Routing persisted; runtime apply deferred because Xray is stopped",
			})
			return
		}
		apiPort := h.findXrayAPIPort()
		if apiPort == 0 {
			writeError(w, http.StatusInternalServerError, "Xray API not available")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		clients, err := xrpc.New(ctx, "127.0.0.1", uint16(apiPort))
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to connect to Xray routing API: %v", err))
			return
		}
		defer clients.Connection.Close()
		if err := applyRoutingRulesHot(ctx, clients.Routing, req.Routing); err != nil {
			if !isRoutingServiceUnavailableError(err) {
				rollbackCtx, cancelRollback := context.WithTimeout(context.Background(), 30*time.Second)
				rollbackErr := applyRoutingRulesHot(rollbackCtx, clients.Routing, originalRouting)
				cancelRollback()
				if rollbackErr != nil {
					writeError(w, http.StatusConflict, fmt.Sprintf("Failed to hot-apply routing rules (upgrade the Xray core if AddRule is unavailable): %v; runtime rollback failed: %v", err, rollbackErr))
					return
				}
				writeError(w, http.StatusConflict, fmt.Sprintf("Failed to hot-apply routing rules (upgrade the Xray core if AddRule is unavailable): %v", err))
				return
			}
			// 旧配置或导入配置可能未在 api.services 中启用 RoutingService；自动补全并回退到重启 Xray 生效，之后即可热更新。
			log.Printf("[Manage] Xray RoutingService 不可用 (%v), 自动补充 api.services.RoutingService 并回退为重启 Xray 生效", err)
			ensureAPIRoutingService(config)
		} else {
			newContent, err := json.MarshalIndent(config, "", "  ")
			if err != nil {
				rollbackCtx, cancelRollback := context.WithTimeout(context.Background(), 30*time.Second)
				_ = applyRoutingRulesHot(rollbackCtx, clients.Routing, originalRouting)
				cancelRollback()
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to marshal config: %v", err))
				return
			}
			if err := writeXrayConfigAtomic(configPath, newContent); err != nil {
				rollbackCtx, cancelRollback := context.WithTimeout(context.Background(), 30*time.Second)
				rollbackErr := applyRoutingRulesHot(rollbackCtx, clients.Routing, originalRouting)
				cancelRollback()
				if rollbackErr != nil {
					writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to persist routing config: %v; runtime rollback failed: %v", err, rollbackErr))
					return
				}
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to persist routing config: %v; runtime rules restored", err))
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success":         true,
				"runtime_applied": true,
				"message":         "Routing updated in runtime and persisted without restarting Xray",
			})
			return
		}
	}

	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to marshal config: %v", err))
		return
	}

	if err := writeXrayConfigAtomic(configPath, newContent); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to write config: %v", err))
		return
	}

	log.Printf("[Manage] Routing config updated")

	// The legacy `set` action also changes top-level observatory configuration,
	// which RoutingService cannot replace safely. Automatic control-plane paths
	// use `set_hot` above; this restart is reserved for an explicit full routing
	// edit from an older/manual caller.
	if req.NoRestart {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Routing updated; xray restart deferred to caller",
		})
		return
	}
	if err := h.restartXrayLocked(); err != nil {
		// 关键防呆:新 routing 配置让 xray 起不来 → 若不回滚,坏配置持久化在磁盘上,之后每次重启
		// 都读到它、xray 永远起不来(gRPC API 死掉 → 所有出站添加报 "connection reset by peer")。
		// 现象:重启 xray 无效、只能手动删掉那条路由出站。这里回滚到改动前的可用配置并重启,
		// 保证一次坏改动不会把 agent 弄挂;并返回错误(而非旧版 success:true),让主控知晓失败。
		log.Printf("[Manage] Routing 更新后重启 Xray 失败,回滚到旧配置: %v", err)
		rolledBack := false
		if werr := writeXrayConfigAtomic(configPath, content); werr != nil {
			log.Printf("[Manage] 回滚写旧配置失败: %v", werr)
		} else if rerr := h.restartXrayLocked(); rerr != nil {
			log.Printf("[Manage] 回滚后重启 Xray 仍失败(旧配置可能本就有问题): %v", rerr)
		} else {
			rolledBack = true
		}
		msg := "路由更新被拒绝:新配置导致 xray 无法启动。原因: " + err.Error()
		if rolledBack {
			msg += "(已回滚到旧配置,xray 已恢复)"
		} else {
			msg += "(回滚失败,请检查 agent xray 状态)"
		}
		writeError(w, http.StatusInternalServerError, msg)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Routing updated and xray restarted",
	})
}

// ================== Batch Apply ==================

// BatchInboundClient 描述一个 add-client 操作。
type BatchInboundClient struct {
	Tag    string                 `json:"tag"`
	Client map[string]interface{} `json:"client"`
}

// BatchRoutingAddition 描述一个 routing rule add-user 操作。
// marktag 优先匹配(legacy 路径),outbound_tag fallback(auto-detected)。
type BatchRoutingAddition struct {
	Marktag     string `json:"marktag,omitempty"`
	OutboundTag string `json:"outbound_tag,omitempty"`
	UserEmail   string `json:"user_email"`
}

// BatchApplyRequest 一次性提交多个 inbound add-client + routing rule add-user 操作。
// 在 inboundsMu 锁内单次读 config + 单次写盘 + per-inbound runtime apply 完成。
type BatchApplyRequest struct {
	InboundClients       []BatchInboundClient   `json:"inbound_clients,omitempty"`
	RoutingUserAdditions []BatchRoutingAddition `json:"routing_user_additions,omitempty"`
	// NoRestart is retained for backward wire compatibility. Routing mutations
	// are now hot-applied when Xray is running and never restart it.
	NoRestart bool `json:"no_restart,omitempty"`
}

// BatchApplyResult 返回每条改动的结果,以及最终的运行时/重启状态。
type BatchApplyResult struct {
	Success         bool     `json:"success"`
	InboundResults  []string `json:"inbound_results,omitempty"`  // 与 InboundClients 一一对应,"ok"/"err: xxx"
	RoutingResults  []string `json:"routing_results,omitempty"`  // 与 RoutingUserAdditions 一一对应
	RuntimeWarnings []string `json:"runtime_warnings,omitempty"` // replaceRuntimeInbound 失败提示
	RoutingChanged  bool     `json:"routing_changed,omitempty"`  // 是否真改了 routing(决定 caller 是否需要重启)
	RestartedXray   bool     `json:"restarted_xray,omitempty"`
	Message         string   `json:"message,omitempty"`
}

func inboundProtocolByTag(config map[string]interface{}, tag string) (string, bool) {
	inbounds, _ := config["inbounds"].([]interface{})
	for _, raw := range inbounds {
		inbound, _ := raw.(map[string]interface{})
		if inboundTag, _ := inbound["tag"].(string); inboundTag == tag {
			protocol, _ := inbound["protocol"].(string)
			return protocol, true
		}
	}
	return "", false
}

// applyAddClientToConfig 在内存中的 xray config 上加 client(幂等),不写盘。
// 返回该 inbound 的 map(供 caller 后续 replaceRuntimeInbound 用),已存在或未变也返回该 map。
func applyAddClientToConfig(config map[string]interface{}, tag string, client map[string]interface{}) (map[string]interface{}, bool, error) {
	inbounds, _ := config["inbounds"].([]interface{})
	for _, ib := range inbounds {
		m, ok := ib.(map[string]interface{})
		if !ok {
			continue
		}
		if t, _ := m["tag"].(string); t != tag {
			continue
		}
		protocol, _ := m["protocol"].(string)
		settings, _ := m["settings"].(map[string]interface{})
		if settings == nil {
			settings = map[string]interface{}{}
			m["settings"] = settings
		}
		if isShadowsocks2022ChaChaInbound(protocol, settings) {
			return nil, false, fmt.Errorf("inbound %s: Shadowsocks 2022 ChaCha20 requires a dedicated inbound with one key", tag)
		}
		var arrKey string
		switch strings.ToLower(protocol) {
		case "vless", "vmess", "trojan", "shadowsocks", "hysteria":
			arrKey = "clients"
		case "anytls", "mieru", "chitanda":
			arrKey = "users"
		case "socks", "http":
			arrKey = "accounts"
		case "wireguard":
			arrKey = "peers"
		default:
			return nil, false, fmt.Errorf("unsupported protocol: %s", protocol)
		}
		clientForConfig := client
		if strings.EqualFold(protocol, "wireguard") {
			peer, err := wireGuardServerPeerFromClient(client)
			if err != nil {
				return nil, false, err
			}
			clientForConfig = peer
		}
		arr, _ := settings[arrKey].([]interface{})
		// 幂等
		for _, c := range arr {
			if cm, ok := c.(map[string]interface{}); ok && matchClientCredential(cm, clientForConfig, protocol) {
				return m, false, nil // 已存在,inbound 未变
			}
		}
		arr = append(arr, clientForConfig)
		settings[arrKey] = arr
		return m, true, nil
	}
	return nil, false, fmt.Errorf("inbound %s not found", tag)
}

func isShadowsocks2022ChaChaInbound(protocol string, settings map[string]interface{}) bool {
	method, _ := settings["method"].(string)
	return strings.EqualFold(protocol, "shadowsocks") &&
		strings.EqualFold(strings.TrimSpace(method), "2022-blake3-chacha20-poly1305")
}

// applyAddUserToRouteInConfig 在 config["routing"].rules 中按 marktag / outboundTag 找匹配 rule,
// 把 userEmail 去重 append 到 rule.user[]。
// 返回是否真的改了(false = 已存在,跳过)。
func applyAddUserToRouteInConfig(config map[string]interface{}, marktag, outboundTag, userEmail string) (bool, error) {
	if strings.TrimSpace(userEmail) == "" {
		return false, fmt.Errorf("user_email is empty")
	}
	if strings.TrimSpace(marktag) == "" && strings.TrimSpace(outboundTag) == "" {
		return false, fmt.Errorf("marktag or outbound_tag required")
	}
	routing, _ := config["routing"].(map[string]interface{})
	if routing == nil {
		return false, fmt.Errorf("no routing config")
	}
	rules, _ := routing["rules"].([]interface{})
	matched := -1
	for i, ru := range rules {
		rm, ok := ru.(map[string]interface{})
		if !ok {
			continue
		}
		if marktag != "" {
			if mt, _ := rm["marktag"].(string); mt == marktag {
				matched = i
				break
			}
		} else if outboundTag != "" {
			if t, _ := rm["outboundTag"].(string); t == outboundTag {
				matched = i
				break
			}
		}
	}
	if matched < 0 {
		return false, fmt.Errorf("rule not found marktag=%q outboundTag=%q", marktag, outboundTag)
	}
	rule := rules[matched].(map[string]interface{})
	users := []interface{}{}
	if existing, ok := rule["user"].([]interface{}); ok {
		users = existing
	}
	for _, u := range users {
		if s, _ := u.(string); s == userEmail {
			return false, nil // 已存在,幂等
		}
	}
	rule["user"] = append(users, userEmail)
	rules[matched] = rule
	routing["rules"] = rules
	config["routing"] = routing
	return true, nil
}

// HandleBatchApply 一次性提交多个 inbound 加 client + routing rule 加 user。
// 在 inboundsMu 锁内单次读 config → 内存修改 → 单次写盘 → per-inbound runtime apply。
// WireGuard client 变更必须使用单条 inbounds 接口,由该路径提供配置与 runtime 原子回滚。
// 用于套餐绑用户:同台 server 上多个 routed 节点的所有改动合并成 1 次 round-trip。
func (h *ManageHandler) HandleBatchApply(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req BatchApplyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if len(req.InboundClients) == 0 && len(req.RoutingUserAdditions) == 0 {
		writeJSON(w, http.StatusOK, BatchApplyResult{Success: true, Message: "nothing to apply"})
		return
	}

	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Batch mutation blocked: "+err.Error())
		return
	}

	configPath := h.findXrayConfigPath()
	if configPath == "" {
		writeError(w, http.StatusNotFound, "Xray config not found")
		return
	}
	content, err := os.ReadFile(configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("read config: %v", err))
		return
	}
	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("parse config: %v", err))
		return
	}
	for _, item := range req.InboundClients {
		if protocol, found := inboundProtocolByTag(config, item.Tag); found && strings.EqualFold(protocol, "wireguard") {
			writeError(w, http.StatusConflict, "WireGuard client mutations are not supported by batch apply; use "+constants.PathChildInbounds)
			return
		}
	}

	originalRouting := map[string]interface{}{}
	if current, ok := config["routing"].(map[string]interface{}); ok {
		if raw, marshalErr := json.Marshal(current); marshalErr == nil {
			_ = json.Unmarshal(raw, &originalRouting)
		}
	}

	result := BatchApplyResult{
		InboundResults: make([]string, len(req.InboundClients)),
		RoutingResults: make([]string, len(req.RoutingUserAdditions)),
	}
	// 受影响 inbound 收集起来:写盘后逐个 replaceRuntimeInbound,而不是每加一个 client 都 reload。
	affectedInbounds := map[string]map[string]interface{}{}
	inboundChanged := false

	for i, item := range req.InboundClients {
		if item.Tag == "" || item.Client == nil {
			result.InboundResults[i] = "err: tag and client required"
			continue
		}
		target, changed, err := applyAddClientToConfig(config, item.Tag, item.Client)
		if err != nil {
			result.InboundResults[i] = "err: " + err.Error()
			continue
		}
		if changed {
			inboundChanged = true
			affectedInbounds[item.Tag] = target
			result.InboundResults[i] = "ok"
		} else {
			result.InboundResults[i] = "ok (no-op)"
		}
	}

	routingChanged := false
	for i, item := range req.RoutingUserAdditions {
		changed, err := applyAddUserToRouteInConfig(config, item.Marktag, item.OutboundTag, item.UserEmail)
		if err != nil {
			result.RoutingResults[i] = "err: " + err.Error()
			continue
		}
		if changed {
			routingChanged = true
			result.RoutingResults[i] = "ok"
		} else {
			result.RoutingResults[i] = "ok (no-op)"
		}
	}
	result.RoutingChanged = routingChanged

	if !inboundChanged && !routingChanged {
		// 全是幂等 no-op,跳过写盘和重启
		result.Success = true
		result.Message = "all no-op, config unchanged"
		writeJSON(w, http.StatusOK, result)
		return
	}

	// 写盘前最后一道兜底:把整个 inbounds/outbounds 数组按 tag 去重。
	dedupeTaggedArrayInPlace(config, "inbounds")
	dedupeTaggedArrayInPlace(config, "outbounds")

	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("marshal config: %v", err))
		return
	}

	var routingClients *xrpc.Clients
	routingRuntimeApplied := false
	restartedForRouting := false
	if routingChanged {
		status := h.currentXrayStatusLocked()
		if status != nil && status.Running {
			apiPort := h.findXrayAPIPort()
			if apiPort == 0 {
				writeError(w, http.StatusInternalServerError, "Xray API not available")
				return
			}
			hotCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			clients, connectErr := xrpc.New(hotCtx, "127.0.0.1", uint16(apiPort))
			if connectErr != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("connect to Xray routing API: %v", connectErr))
				return
			}
			routingClients = clients
			defer routingClients.Connection.Close()
			routing, _ := config["routing"].(map[string]interface{})
			if hotErr := applyRoutingRulesHot(hotCtx, routingClients.Routing, routing); hotErr != nil {
				if !isRoutingServiceUnavailableError(hotErr) {
					rollbackCtx, cancelRollback := context.WithTimeout(context.Background(), 30*time.Second)
					rollbackErr := applyRoutingRulesHot(rollbackCtx, routingClients.Routing, originalRouting)
					cancelRollback()
					if rollbackErr != nil {
						writeError(w, http.StatusConflict, fmt.Sprintf("hot-apply routing: %v; runtime rollback failed: %v", hotErr, rollbackErr))
						return
					}
					writeError(w, http.StatusConflict, fmt.Sprintf("hot-apply routing: %v", hotErr))
					return
				}
				log.Printf("[BatchApply] Xray RoutingService 不可用 (%v), 自动补充 api.services.RoutingService 并回退为重启 Xray 生效", hotErr)
				if ensureAPIRoutingService(config) {
					if updatedContent, merr := json.MarshalIndent(config, "", "  "); merr == nil {
						newContent = updatedContent
					}
				}
				restartedForRouting = true
			} else {
				routingRuntimeApplied = true
			}
		}
	}
	if err := writeXrayConfigAtomic(configPath, newContent); err != nil {
		if routingRuntimeApplied {
			rollbackCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if rollbackErr := applyRoutingRulesHot(rollbackCtx, routingClients.Routing, originalRouting); rollbackErr != nil {
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("persist config: %v; runtime routing rollback failed: %v", err, rollbackErr))
				return
			}
		}
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("persist config: %v", err))
		return
	}

	if restartedForRouting {
		if rerr := h.restartXrayLocked(); rerr != nil {
			log.Printf("[BatchApply] Routing 回退重启 Xray 失败, 回滚旧配置: %v", rerr)
			if werr := writeXrayConfigAtomic(configPath, content); werr != nil {
				log.Printf("[BatchApply] 回滚写旧配置失败: %v", werr)
			} else if rrerr := h.restartXrayLocked(); rrerr != nil {
				log.Printf("[BatchApply] 回滚后重启 Xray 仍失败: %v", rrerr)
			}
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("batch apply restart xray failed (rolled back): %v", rerr))
			return
		}
		routingRuntimeApplied = true
	} else if inboundChanged {
		// 运行时应用:对每个改过的 inbound 做一次 replaceRuntimeInbound。失败只警告,不打断。
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for tag, target := range affectedInbounds {
			if err := h.replaceRuntimeInbound(ctx, tag, target); err != nil {
				log.Printf("[BatchApply] runtime apply tag=%s failed: %v", tag, err)
				result.RuntimeWarnings = append(result.RuntimeWarnings, fmt.Sprintf("%s: %v", tag, err))
			}
		}
	}

	result.Success = true
	if routingChanged && !routingRuntimeApplied {
		result.Message = "batch persisted; routing runtime apply deferred because Xray is stopped"
	} else {
		result.Message = fmt.Sprintf("applied %d inbound + %d routing changes", len(affectedInbounds), len(req.RoutingUserAdditions))
	}
	writeJSON(w, http.StatusOK, result)
}

// ================== 辅助函数 ==================

func (h *ManageHandler) findXrayConfigPath() string {
	// embedded 模式下,Discover 找不到运行中的外置 xray 进程(没了)/systemd unit 指的是已归档路径(无效),
	// 会回退到 static paths;但更直接的是用 embedded 的标准路径,跟启动时一致。
	if h.xrayMode == "embedded" {
		if p := constants.DefaultXrayConfigPaths[0]; fileExists(p) {
			return p
		}
	}
	p := discovery.Discover()
	if p.ConfigPath != "" {
		return p.ConfigPath
	}
	return ""
}

func (h *ManageHandler) findXrayConfigInfo() discovery.XrayPaths {
	if h.xrayMode == "embedded" {
		p := constants.DefaultXrayConfigPaths[0]
		if fileExists(p) {
			return discovery.XrayPaths{ConfigPath: p}
		}
	}
	return discovery.Discover()
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func (h *ManageHandler) findXrayAPIPort() int {
	configPath := h.findXrayConfigPath()
	if configPath == "" {
		return 0
	}

	content, err := os.ReadFile(configPath)
	if err != nil {
		return 0
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		return 0
	}

	inbounds, ok := config["inbounds"].([]interface{})
	if !ok {
		return 0
	}

	for _, ib := range inbounds {
		inbound, ok := ib.(map[string]interface{})
		if !ok {
			continue
		}
		tag, _ := inbound["tag"].(string)
		if tag == "api" {
			port, ok := inbound["port"].(float64)
			if ok {
				return int(port)
			}
		}
	}

	return 10085
}

func (h *ManageHandler) addInbound(ctx context.Context, handlerClient command.HandlerServiceClient, inbound map[string]interface{}) error {
	inboundJSON, err := json.Marshal(inbound)
	if err != nil {
		return fmt.Errorf("failed to marshal inbound: %w", err)
	}

	inboundConfig := &conf.InboundDetourConfig{}
	if err := json.Unmarshal(inboundJSON, inboundConfig); err != nil {
		return fmt.Errorf("failed to unmarshal inbound config: %w", err)
	}

	rawConfig, err := inboundConfig.Build()
	if err != nil {
		return fmt.Errorf("failed to build inbound config: %w", err)
	}

	if tag, ok := inbound["tag"].(string); ok && tag != "" {
		_, _ = handlerClient.RemoveInbound(ctx, &command.RemoveInboundRequest{
			Tag: tag,
		})
	}

	_, err = handlerClient.AddInbound(ctx, &command.AddInboundRequest{
		Inbound: rawConfig,
	})
	return err
}

func (h *ManageHandler) removeInbound(ctx context.Context, handlerClient command.HandlerServiceClient, tag string) error {
	_, err := handlerClient.RemoveInbound(ctx, &command.RemoveInboundRequest{
		Tag: tag,
	})
	return err
}

func (h *ManageHandler) addOutbound(ctx context.Context, handlerClient command.HandlerServiceClient, outbound map[string]interface{}) error {
	outboundJSON, err := json.Marshal(outbound)
	if err != nil {
		return fmt.Errorf("failed to marshal outbound: %w", err)
	}

	outboundConfig := &conf.OutboundDetourConfig{}
	if err := json.Unmarshal(outboundJSON, outboundConfig); err != nil {
		return fmt.Errorf("failed to unmarshal outbound config: %w", err)
	}

	rawConfig, err := outboundConfig.Build()
	if err != nil {
		return fmt.Errorf("failed to build outbound config: %w", err)
	}

	_, err = handlerClient.AddOutbound(ctx, &command.AddOutboundRequest{
		Outbound: rawConfig,
	})
	return err
}

func (h *ManageHandler) removeOutbound(ctx context.Context, handlerClient command.HandlerServiceClient, tag string) error {
	_, err := handlerClient.RemoveOutbound(ctx, &command.RemoveOutboundRequest{
		Tag: tag,
	})
	return err
}

func (h *ManageHandler) persistInboundAtPath(configPath string, inbound map[string]interface{}) error {
	content, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}

	upsertInboundInConfig(config, inbound)

	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	return writeXrayConfigAtomic(configPath, newContent)
}

func prepareInboundForPersistence(snapshot configFileSnapshot, inbound map[string]interface{}) (map[string]interface{}, error) {
	var config map[string]interface{}
	if snapshot.existed {
		if err := json.Unmarshal(snapshot.content, &config); err != nil {
			return nil, fmt.Errorf("failed to parse config: %w", err)
		}
	} else {
		config = make(map[string]interface{})
	}
	content, err := json.Marshal(inbound)
	if err != nil {
		return nil, fmt.Errorf("failed to clone inbound: %w", err)
	}
	var prepared map[string]interface{}
	if err := json.Unmarshal(content, &prepared); err != nil {
		return nil, fmt.Errorf("failed to clone inbound: %w", err)
	}
	return upsertInboundInConfig(config, prepared), nil
}

func upsertInboundInConfig(config map[string]interface{}, inbound map[string]interface{}) map[string]interface{} {
	// 按 tag 去重:同 tag 已存在则替换,不存在再 append。
	// 防止主控老代码 `GET → modify → POST remove + POST add` 在并发下因竞态丢 remove 而 append 出多份(case:套餐绑用户的 4 个 POST 在 inboundsMu 内序列化后,
	//   M1.remove → 0
	//   M2.remove → 0
	//   M1.add    → 1
	//   M2.add    → 持续 append 出 2 份
	// 历史上 us-a / Akko SJC 的 vless-443 被复制成 3 份就是这个原因)。
	// agent inboundsMu 已经能挡跨连接的并发,但 persistInbound 自己幂等才是最后一道兜底。
	newTag, _ := inbound["tag"].(string)
	inbounds, _ := config["inbounds"].([]interface{})
	if newTag != "" {
		replaced := false
		for i, ib := range inbounds {
			m, ok := ib.(map[string]interface{})
			if !ok {
				continue
			}
			if t, _ := m["tag"].(string); t == newTag {
				inbounds[i] = inbound
				replaced = true
				break
			}
		}
		if !replaced {
			inbounds = append(inbounds, inbound)
		}
	} else {
		// tag 缺失的退化路径(理论上 listInbounds 的 promote 应该把它补上,此处只兜底)
		inbounds = append(inbounds, inbound)
	}
	config["inbounds"] = inbounds

	// 最后一道兜底:整组重新 dedupe,无论上面 if/else 路径走了哪条,
	// 写盘前同 tag 数组里最多保留一份。
	dedupeTaggedArrayInPlace(config, "inbounds")
	dedupeTaggedArrayInPlace(config, "outbounds")

	if newTag != "" {
		finalInbounds, _ := config["inbounds"].([]interface{})
		for _, raw := range finalInbounds {
			candidate, _ := raw.(map[string]interface{})
			if candidateTag, _ := candidate["tag"].(string); candidateTag == newTag {
				return candidate
			}
		}
	}
	return inbound
}

func (h *ManageHandler) removeInboundFromConfigAtPath(configPath, tag string) error {
	content, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}

	inbounds, _ := config["inbounds"].([]interface{})
	var newInbounds []interface{}
	for _, ib := range inbounds {
		inbound, ok := ib.(map[string]interface{})
		if !ok {
			newInbounds = append(newInbounds, ib)
			continue
		}
		ibTag, _ := inbound["tag"].(string)
		if ibTag == tag {
			continue // 精确匹配 → 删
		}
		// listInbounds 会给 tag 缺失的 inbound 虚拟一个 `<protocol>-<port>` tag 让前端能引用,
		// remove 时也要识别这种虚拟 tag,否则原 inbound 永远删不掉 → RelayDock 再 add 一份 → 同端口两份 inbound → xray 启动失败
		if ibTag == "" {
			proto, _ := inbound["protocol"].(string)
			port := 0
			switch p := inbound["port"].(type) {
			case float64:
				port = int(p)
			case int:
				port = p
			}
			if proto != "" && port > 0 && tag == fmt.Sprintf("%s-%d", proto, port) {
				continue
			}
		}
		newInbounds = append(newInbounds, ib)
	}
	config["inbounds"] = newInbounds

	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	return writeXrayConfigAtomic(configPath, newContent)
}

func (h *ManageHandler) persistOutbound(outbound map[string]interface{}) error {
	configPath := h.findXrayConfigPath()
	if configPath == "" {
		return fmt.Errorf("config file not found")
	}

	content, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}

	outbounds, _ := config["outbounds"].([]interface{})
	outbounds = append(outbounds, outbound)
	config["outbounds"] = outbounds

	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	return os.WriteFile(configPath, newContent, 0644)
}

// replaceOutboundInConfig 按 oldTag 找到现有 outbound,在原位置原地替换为新 outbound;
// 找不到则追加在末尾(保持与 add 行为一致)。这是为了让 UI 编辑保存后,出站不会被甩到列表末尾。
func (h *ManageHandler) replaceOutboundInConfig(oldTag string, outbound map[string]interface{}) error {
	configPath := h.findXrayConfigPath()
	if configPath == "" {
		return fmt.Errorf("config file not found")
	}
	content, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}
	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}
	outbounds, _ := config["outbounds"].([]interface{})
	replaced := false
	for i, ob := range outbounds {
		om, ok := ob.(map[string]interface{})
		if !ok {
			continue
		}
		if t, _ := om["tag"].(string); t == oldTag {
			outbounds[i] = outbound
			replaced = true
			break
		}
	}
	if !replaced {
		outbounds = append(outbounds, outbound)
	}
	config["outbounds"] = outbounds
	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	return os.WriteFile(configPath, newContent, 0644)
}

func (h *ManageHandler) removeOutboundFromConfig(tag string) error {
	configPath := h.findXrayConfigPath()
	if configPath == "" {
		return fmt.Errorf("config file not found")
	}

	content, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}

	outbounds, _ := config["outbounds"].([]interface{})
	var newOutbounds []interface{}
	for _, ob := range outbounds {
		outbound, ok := ob.(map[string]interface{})
		if !ok {
			newOutbounds = append(newOutbounds, ob)
			continue
		}
		obTag, _ := outbound["tag"].(string)
		if obTag != tag {
			newOutbounds = append(newOutbounds, ob)
		}
	}
	config["outbounds"] = newOutbounds

	newContent, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	return os.WriteFile(configPath, newContent, 0644)
}

// ================== 扫描 ==================

// ScanResponse 表示扫描接口响应。
type ScanResponse struct {
	Success             bool                     `json:"success"`
	Message             string                   `json:"message"`
	XrayRunning         bool                     `json:"xray_running"`
	XrayVersion         string                   `json:"xray_version,omitempty"`
	APIPort             int                      `json:"api_port,omitempty"`
	ConfigPath          string                   `json:"config_path,omitempty"`
	Inbounds            []map[string]interface{} `json:"inbounds,omitempty"`
	ConfigModified      bool                     `json:"config_modified,omitempty"`
	ConfigAddedSections []string                 `json:"config_added_sections,omitempty"`
}

// 处理 POST /api/child/scan。
func (h *ManageHandler) HandleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	log.Printf("[Manage] Scanning for Xray process...")

	response := ScanResponse{
		Success: true,
		Message: "Scan completed",
	}

	xrayStatus := h.getXrayStatus()
	if xrayStatus != nil {
		response.XrayRunning = xrayStatus.Running
		response.XrayVersion = xrayStatus.Version
	}

	configPath := h.findXrayConfigPath()
	if configPath != "" {
		response.ConfigPath = configPath
		response.APIPort = h.findXrayAPIPort()

		content, err := os.ReadFile(configPath)
		if err == nil {
			var config map[string]interface{}
			if json.Unmarshal(content, &config) == nil {
				if inbounds, ok := config["inbounds"].([]interface{}); ok {
					for _, ib := range inbounds {
						if inbound, ok := ib.(map[string]interface{}); ok {
							if tag, _ := inbound["tag"].(string); tag == "api" {
								continue
							}
							response.Inbounds = append(response.Inbounds, inbound)
						}
					}
				}
			}
		}
	}

	if response.XrayRunning {
		response.Message = fmt.Sprintf("Xray is running, found %d inbound(s)", len(response.Inbounds))
	} else if xrayStatus != nil && xrayStatus.Installed {
		response.Message = "Xray is installed but not running"
	} else {
		response.Message = "Xray is not installed"
	}

	log.Printf("[Manage] Scan result: %s", response.Message)

	writeJSON(w, http.StatusOK, response)
}

// ================== Xray 配置自动补全 ==================

// EnsureXrayConfigResult 表示配置检查结果。
type EnsureXrayConfigResult struct {
	ConfigPath    string   `json:"config_path"`
	Modified      bool     `json:"modified"`
	AddedSections []string `json:"added_sections,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// 检查并补全 Xray 配置。
func (h *ManageHandler) EnsureXrayConfig() *EnsureXrayConfigResult {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	return h.ensureXrayConfigLocked()
}

func (h *ManageHandler) ensureXrayConfigLocked() *EnsureXrayConfigResult {
	result := &EnsureXrayConfigResult{}
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		result.Error = "Xray config auto-update blocked: " + err.Error()
		return result
	}

	configPath := h.findXrayConfigPath()
	if configPath == "" {
		result.Error = "Xray config not found"
		return result
	}
	result.ConfigPath = configPath

	content, err := os.ReadFile(configPath)
	if err != nil {
		result.Error = fmt.Sprintf("Failed to read config: %v", err)
		return result
	}

	var config map[string]interface{}
	if err := json.Unmarshal(content, &config); err != nil {
		result.Error = fmt.Sprintf("Invalid JSON: %v", err)
		return result
	}

	modified := false

	if _, ok := config["api"]; !ok {
		config["api"] = map[string]interface{}{
			"tag":      "api",
			"services": []interface{}{"HandlerService", "LoggerService", "StatsService", "RoutingService"},
		}
		result.AddedSections = append(result.AddedSections, "api")
		modified = true
	}

	if _, ok := config["stats"]; !ok {
		config["stats"] = map[string]interface{}{}
		result.AddedSections = append(result.AddedSections, "stats")
		modified = true
	}

	if !h.hasValidPolicy(config) {
		config["policy"] = h.getTemplatePolicy()
		result.AddedSections = append(result.AddedSections, "policy")
		modified = true
	}

	if !h.hasAPIInbound(config) {
		h.addAPIInbound(config)
		result.AddedSections = append(result.AddedSections, "api_inbound")
		modified = true
	}

	if !h.hasAPIRoutingRule(config) {
		h.addAPIRoutingRule(config)
		result.AddedSections = append(result.AddedSections, "api_routing_rule")
		modified = true
	}

	if !h.hasRequiredOutbounds(config) {
		h.addRequiredOutbounds(config)
		result.AddedSections = append(result.AddedSections, "outbounds")
		modified = true
	}

	if _, ok := config["metrics"]; !ok {
		config["metrics"] = map[string]interface{}{
			"tag":    "Metrics",
			"listen": "127.0.0.1:38889",
		}
		result.AddedSections = append(result.AddedSections, "metrics")
		modified = true
	}

	if _, ok := config["log"]; !ok {
		config["log"] = map[string]interface{}{
			"loglevel": "error",
		}
		result.AddedSections = append(result.AddedSections, "log")
		modified = true
	}

	if h.ensureRoutingRules(config) {
		result.AddedSections = append(result.AddedSections, "routing_rules")
		modified = true
	}

	// 8a9f8c9 移除 fix_openai 路由规则,但残留在老 agent 的 config.json 里 —
	// 启动期顺手清掉,跟主控的 migration 双端对齐,避免触发"配置漂移"提示。
	if h.removeDeprecatedRoutingRules(config) {
		result.AddedSections = append(result.AddedSections, "removed_deprecated_routing_rules")
		modified = true
	}

	// 兜底 tag 去重(这里是 agent 每次启动 + 任何配置写入都会经过的检查路径,挂一道保险)。
	if removed := dedupeTaggedArrayInPlace(config, "inbounds"); removed > 0 {
		result.AddedSections = append(result.AddedSections, fmt.Sprintf("dedupe_inbounds_removed=%d", removed))
		modified = true
	}
	if removed := dedupeTaggedArrayInPlace(config, "outbounds"); removed > 0 {
		result.AddedSections = append(result.AddedSections, fmt.Sprintf("dedupe_outbounds_removed=%d", removed))
		modified = true
	}

	if modified {
		backupPath := configPath + ".backup"
		if err := os.WriteFile(backupPath, content, 0644); err != nil {
			log.Printf("[Manage] Warning: failed to backup config: %v", err)
		}

		newContent, _ := json.MarshalIndent(config, "", "    ")
		if err := os.WriteFile(configPath, newContent, 0644); err != nil {
			result.Error = fmt.Sprintf("Failed to write config: %v", err)
			return result
		}
		result.Modified = true
		log.Printf("[Manage] Xray config updated, added: %v", result.AddedSections)
	}

	return result
}

func (h *ManageHandler) hasValidPolicy(config map[string]interface{}) bool {
	policy, ok := config["policy"].(map[string]interface{})
	if !ok {
		return false
	}

	levels, ok := policy["levels"].(map[string]interface{})
	if !ok {
		return false
	}
	level0, ok := levels["0"].(map[string]interface{})
	if !ok {
		return false
	}

	statsUplink, _ := level0["statsUserUplink"].(bool)
	statsDownlink, _ := level0["statsUserDownlink"].(bool)

	return statsUplink && statsDownlink
}

func (h *ManageHandler) getTemplatePolicy() map[string]interface{} {
	return map[string]interface{}{
		"levels": map[string]interface{}{
			"0": map[string]interface{}{
				"handshake":         float64(5),
				"connIdle":          float64(300),
				"uplinkOnly":        float64(2),
				"downlinkOnly":      float64(2),
				"statsUserUplink":   true,
				"statsUserDownlink": true,
			},
		},
		"system": map[string]interface{}{
			"statsInboundUplink":    true,
			"statsInboundDownlink":  true,
			"statsOutboundUplink":   true,
			"statsOutboundDownlink": true,
		},
	}
}

func (h *ManageHandler) hasAPIInbound(config map[string]interface{}) bool {
	inbounds, ok := config["inbounds"].([]interface{})
	if !ok {
		return false
	}
	for _, ib := range inbounds {
		if inbound, ok := ib.(map[string]interface{}); ok {
			if tag, _ := inbound["tag"].(string); tag == "api" {
				return true
			}
		}
	}
	return false
}

func (h *ManageHandler) addAPIInbound(config map[string]interface{}) {
	apiInbound := map[string]interface{}{
		"tag":      "api",
		"port":     float64(46736),
		"listen":   constants.LocalhostIP,
		"protocol": "dokodemo-door",
		"settings": map[string]interface{}{
			"address": constants.LocalhostIP,
		},
	}

	inbounds, ok := config["inbounds"].([]interface{})
	if !ok {
		inbounds = []interface{}{}
	}
	config["inbounds"] = append([]interface{}{apiInbound}, inbounds...)
}

func (h *ManageHandler) hasAPIRoutingRule(config map[string]interface{}) bool {
	routing, ok := config["routing"].(map[string]interface{})
	if !ok {
		return false
	}
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		return false
	}
	for _, r := range rules {
		if rule, ok := r.(map[string]interface{}); ok {
			if outboundTag, _ := rule["outboundTag"].(string); outboundTag == "api" {
				return true
			}
		}
	}
	return false
}

func (h *ManageHandler) addAPIRoutingRule(config map[string]interface{}) {
	apiRule := map[string]interface{}{
		"type":        "field",
		"inboundTag":  []interface{}{"api"},
		"outboundTag": "api",
	}

	routing, ok := config["routing"].(map[string]interface{})
	if !ok {
		routing = map[string]interface{}{
			"domainStrategy": "IPIfNonMatch",
			"rules":          []interface{}{},
		}
		config["routing"] = routing
	}

	rules, ok := routing["rules"].([]interface{})
	if !ok {
		rules = []interface{}{}
	}
	routing["rules"] = append([]interface{}{apiRule}, rules...)
}

func (h *ManageHandler) hasRequiredOutbounds(config map[string]interface{}) bool {
	outbounds, ok := config["outbounds"].([]interface{})
	if !ok {
		return false
	}
	hasDirect, hasBlock := false, false
	for _, ob := range outbounds {
		if outbound, ok := ob.(map[string]interface{}); ok {
			switch tag, _ := outbound["tag"].(string); tag {
			case "direct":
				hasDirect = true
			case "block":
				hasBlock = true
			}
		}
	}
	return hasDirect && hasBlock
}

func (h *ManageHandler) addRequiredOutbounds(config map[string]interface{}) {
	outbounds, ok := config["outbounds"].([]interface{})
	if !ok {
		outbounds = []interface{}{}
	}

	tags := map[string]bool{}
	for _, ob := range outbounds {
		if outbound, ok := ob.(map[string]interface{}); ok {
			if tag, _ := outbound["tag"].(string); tag != "" {
				tags[tag] = true
			}
		}
	}

	if !tags["direct"] {
		outbounds = append(outbounds, map[string]interface{}{
			"tag":      "direct",
			"protocol": "freedom",
		})
	}
	if !tags["block"] {
		outbounds = append(outbounds, map[string]interface{}{
			"tag":      "block",
			"protocol": "blackhole",
		})
	}
	config["outbounds"] = outbounds
}

func (h *ManageHandler) ensureRoutingRules(config map[string]interface{}) bool {
	// 已初始化的 routing(存在 rules 数组,哪怕为空)完全交给主控/用户管理,不再强行补默认规则。
	// 否则用户在面板删掉的默认规则(geoip:private / ban_geoip_cn / ban_bt)每次 agent 启动都被加回,
	// 导致 agent 实配与主控 snapshot 不一致 → 误报"配置漂移"。默认规则改由主控模板
	// (templates/default/config.json)在首次部署时下发,agent 只负责给「完全没有 routing.rules 的
	// 遗留/空配置」兜底注入一次。
	routing, ok := config["routing"].(map[string]interface{})
	if ok {
		if _, hasRules := routing["rules"].([]interface{}); hasRules {
			return false
		}
	} else {
		routing = map[string]interface{}{"domainStrategy": "IPIfNonMatch"}
		config["routing"] = routing
	}

	// 到这里说明 routing 没有 rules 数组(全新 / 遗留空配置)→ 注入一次默认规则(保留已有 domainStrategy)。
	routing["rules"] = []interface{}{
		map[string]interface{}{"type": "field", "protocol": []interface{}{"bittorrent"}, "marktag": "ban_bt", "outboundTag": "block"},
		map[string]interface{}{"type": "field", "ip": []interface{}{"geoip:private"}, "outboundTag": "block"},
	}
	return true
}

// removeDeprecatedRoutingRules 一次性清理已废弃的路由规则(按 marktag 白名单匹配)。
// 历史版本 ensureRoutingRules 注入过 fix_openai 等规则,新版本不再需要,但残留在老 agent 的 config.json 里 —
// 启动期顺手清掉,避免长期跟主控 snapshot 不一致触发"配置漂移"提示。
// 返回 true 表示有改动,调用方据此触发 marshal+writeFile(沿用 EnsureXrayConfig 已有写回路径)。
// 幂等:第二次启动 rules 里已无废弃 marktag → 返回 false,no-op。
func (h *ManageHandler) removeDeprecatedRoutingRules(config map[string]interface{}) bool {
	deprecated := map[string]bool{
		"fix_openai": true, // 8a9f8c9 移除,geosite:openai → direct
	}
	routing, _ := config["routing"].(map[string]interface{})
	if routing == nil {
		return false
	}
	rules, _ := routing["rules"].([]interface{})
	if len(rules) == 0 {
		return false
	}
	kept := make([]interface{}, 0, len(rules))
	removed := 0
	for _, r := range rules {
		rule, _ := r.(map[string]interface{})
		if rule != nil {
			if tag, _ := rule["marktag"].(string); deprecated[tag] {
				removed++
				continue
			}
		}
		kept = append(kept, r)
	}
	if removed == 0 {
		return false
	}
	routing["rules"] = kept
	log.Printf("[EnsureXrayConfig] removeDeprecatedRoutingRules: removed %d rule(s) (deprecated marktag)", removed)
	return true
}

// ================== 证书部署 ==================

// CertDeployRequest 表示主控端下发的证书部署请求。
type CertDeployRequest struct {
	Domain    string `json:"domain"`
	CertPEM   string `json:"cert_pem"`
	KeyPEM    string `json:"key_pem"`
	CertPath  string `json:"cert_path"`
	KeyPath   string `json:"key_path"`
	Reload    string `json:"reload"`              // nginx, xray, both, none
	Automatic bool   `json:"automatic,omitempty"` // 续签/同步，不得重启 Xray
}

// 处理 POST /api/child/cert/deploy。
func (h *ManageHandler) HandleCertDeploy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req CertDeployRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.CertPEM == "" || req.KeyPEM == "" || req.CertPath == "" || req.KeyPath == "" {
		writeError(w, http.StatusBadRequest, "cert_pem, key_pem, cert_path, key_path are required")
		return
	}
	h.certDeployMu.Lock()
	defer h.certDeployMu.Unlock()

	reloadTarget := strings.ToLower(strings.TrimSpace(req.Reload))
	automaticXrayReloadSuppressed := false
	if req.Automatic && (reloadTarget == "xray" || reloadTarget == "both") {
		automaticXrayReloadSuppressed = true
		if reloadTarget == "both" {
			reloadTarget = "nginx"
		} else {
			reloadTarget = "none"
		}
	}
	xrayReload := reloadTarget == "xray" || reloadTarget == "both"
	nginxReload := reloadTarget == "nginx" || reloadTarget == "both"
	xrayWasRunning := false
	if xrayReload {
		h.inboundsMu.Lock()
		defer h.inboundsMu.Unlock()
		if status := h.currentXrayStatusLocked(); status != nil {
			xrayWasRunning = status.Running
		}
	}

	deployment, err := deployCertFiles(req.CertPEM, req.KeyPEM, req.CertPath, req.KeyPath)
	if err != nil {
		log.Printf("[CertDeploy] Failed to deploy cert for %s: %v", req.Domain, err)
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("deploy failed: %v", err))
		return
	}
	if nginxReload {
		if err := reloadNginx(); err != nil {
			activationErr := rollbackCertDeploymentAfterReloadFailure(
				deployment,
				fmt.Errorf("nginx reload failed: %w", err),
				func() error {
					if recoveryErr := reloadNginx(); recoveryErr != nil {
						return fmt.Errorf("reload nginx with restored certificate: %w", recoveryErr)
					}
					return nil
				},
			)
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("certificate activation failed: %v", activationErr))
			return
		}
	}
	if xrayReload && xrayWasRunning {
		if err := h.restartXrayLocked(); err != nil {
			recovery := make([]func() error, 0, 2)
			if nginxReload {
				recovery = append(recovery, func() error {
					if recoveryErr := reloadNginx(); recoveryErr != nil {
						return fmt.Errorf("reload nginx with restored certificate: %w", recoveryErr)
					}
					return nil
				})
			}
			recovery = append(recovery, func() error {
				if recoveryErr := h.restartXrayLocked(); recoveryErr != nil {
					return fmt.Errorf("restart xray with restored certificate: %w", recoveryErr)
				}
				if recoveryErr := h.completeInboundMutationRecoveryAfterRuntimeStartLocked(); recoveryErr != nil {
					return fmt.Errorf("complete inbound recovery after certificate rollback: %w", recoveryErr)
				}
				return nil
			})
			activationErr := rollbackCertDeploymentAfterReloadFailure(
				deployment,
				fmt.Errorf("xray reload failed: %w", err),
				recovery...,
			)
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("certificate activation failed: %v", activationErr))
			return
		}
		if err := h.completeInboundMutationRecoveryAfterRuntimeStartLocked(); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("xray reloaded but inbound recovery remains blocked: %v", err))
			return
		}
	}

	message := fmt.Sprintf("certificate for %s deployed", req.Domain)
	if automaticXrayReloadSuppressed {
		message += "; automatic Xray reload suppressed"
		log.Printf("[CertDeploy] Suppressed automatic Xray reload for %s", req.Domain)
	}
	if xrayReload && !xrayWasRunning {
		message += "; Xray is stopped, reload deferred"
		log.Printf("[CertDeploy] Xray is stopped; certificate reload deferred for %s", req.Domain)
	}
	log.Printf("[CertDeploy] Successfully deployed cert for %s to %s", req.Domain, req.CertPath)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": message,
	})
}

func deployNginxSSLConfig(domain string) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return
	}

	confDir := constants.NginxConfigDirPaths[4]
	if _, err := os.Stat(confDir); err != nil {
		confDir = constants.NginxConfigDirPaths[0]
	}

	certDir := filepath.Join(confDir, "cert")
	os.MkdirAll(certDir, 0755)

	serverBlock := renderNginxSSLServerBlock(domain)

	// 写入 conf.d，或通过 include 挂载
	confDDir := filepath.Join(confDir, "conf.d")
	os.MkdirAll(confDDir, 0755)
	sslConfPath := filepath.Join(confDDir, "ssl.conf")

	if err := os.WriteFile(sslConfPath, []byte(serverBlock), 0644); err != nil {
		log.Printf("[Manage] Failed to write nginx SSL config: %v", err)
		return
	}

	// 确保主 nginx.conf 包含 conf.d/*.conf
	mainConf := filepath.Join(confDir, "nginx.conf")
	content, err := os.ReadFile(mainConf)
	if err != nil {
		log.Printf("[Manage] Failed to read nginx.conf: %v", err)
		return
	}

	includeDirective := "include conf.d/*.conf;"
	if !strings.Contains(string(content), includeDirective) {
		// 在 http 块最后一个右括号前插入 include
		text := string(content)
		lastBrace := strings.LastIndex(text, "}")
		if lastBrace > 0 {
			text = text[:lastBrace] + "    " + includeDirective + "\n" + text[lastBrace:]
			if err := os.WriteFile(mainConf, []byte(text), 0644); err != nil {
				log.Printf("[Manage] Failed to update nginx.conf with include: %v", err)
				return
			}
		}
	}

	log.Printf("[Manage] Nginx SSL config deployed for domain %s at %s", domain, sslConfPath)
}

func renderNginxSSLServerBlock(domain string) string {
	return fmt.Sprintf(`server {
    listen 443 ssl http2 default_server;
    listen [::]:443 ssl http2;
    server_name %s;
    ssl_certificate  cert/%s.pem;
    ssl_certificate_key cert/%s.key;
    ssl_session_timeout 5m;
    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE:ECDH:AES:HIGH:!NULL:!aNULL:!MD5:!ADH:!RC4;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;

    location / {
        root /usr/local/nginx/html;
        index index.html;
    }
}
`, domain, domain, domain)
}

// HandleNginxSetupSSL 处理 POST /api/child/nginx/setup-ssl。
// 部署 nginx.conf 和 servers/{domain}.conf。
func (h *ManageHandler) HandleNginxSetupSSL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req nginxSetupSSLRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}
	requestedMode := req.NginxMode
	if strings.TrimSpace(requestedMode) == "" {
		requestedMode = h.currentNginxMode()
	}
	nginxMode, err := normalizeNginxMode(requestedMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.reusesExistingNginx() && nginxMode != constants.NginxModeReuseExisting {
		writeError(w, http.StatusConflict, "nginx is externally owned (reuse_existing); managed setup is disabled")
		return
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))

	// domain 会拼进 servers/{domain}.conf,必须是合法主机名,否则可路径穿越写任意文件。
	if !util.ValidHostname(domain) {
		writeError(w, http.StatusBadRequest, "invalid domain")
		return
	}

	if nginxMode == constants.NginxModeReuseExisting {
		if strings.TrimSpace(req.DomainConfig) == "" {
			writeError(w, http.StatusBadRequest, "domain_config is required when nginx_mode is reuse_existing")
			return
		}
		result, err := setupNginxReuseExisting(domain, req.DomainConfig)
		if err != nil {
			log.Printf("[Manage] reuse-existing nginx setup failed (domain=%s): %v", domain, err)
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("reuse existing nginx failed: %v", err))
			return
		}
		log.Printf("[Manage] reuse-existing nginx config active (domain=%s config=%s loader=%s)", domain, result.ConfigPath, result.LoaderPath)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":          true,
			"message":          fmt.Sprintf("SSL config deployed for %s using the existing nginx", domain),
			"nginx_mode":       constants.NginxModeReuseExisting,
			"config_path":      result.ConfigPath,
			"loader_path":      result.LoaderPath,
			"main_config_path": result.MainConfigPath,
			"include_pattern":  result.IncludePattern,
		})
		return
	}

	// confDir 选择:优先用 nginx -V 拿编译路径(权威),不用就 fallback stat(老逻辑兼容)。
	// 老逻辑的 bug:install-nginx.sh 异步装时,stat 容易在 5s deploy 窗口里返回"不存在" →
	// 写到 /etc/nginx → nginx 装完后实际 conf-path 是 /usr/local/nginx/nginx.conf → 读不到。
	confDir := detectNginxConfDirFromBinary()
	confDirAuthoritative := confDir != "" // detect 出的 conf-path 100% 可信,跟 nginx 跑时一致
	if confDir == "" {
		confDir = constants.NginxPrimaryPrefixDir
		if _, err := os.Stat(confDir); err != nil {
			confDir = constants.NginxConfigDirPaths[0]
		}
	}
	log.Printf("[Manage] setup-ssl confDir=%s authoritative=%v (domain=%s)", confDir, confDirAuthoritative, domain)

	// 确保证书和 servers 目录存在
	os.MkdirAll(filepath.Join(confDir, "cert"), 0755)
	os.MkdirAll(filepath.Join(confDir, "servers"), 0755)

	if req.NginxConfig != "" {
		// 下发主 nginx.conf
		mainConf := filepath.Join(confDir, "nginx.conf")
		if content, err := os.ReadFile(mainConf); err == nil {
			os.WriteFile(mainConf+".bak."+time.Now().Format("20060102150405"), content, 0644)
		}
		if err := os.WriteFile(mainConf, []byte(req.NginxConfig), 0644); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to write nginx.conf: %v", err))
			return
		}
		log.Printf("[Manage] nginx.conf deployed at %s", mainConf)
	}

	if req.DomainConfig != "" {
		// 下发域名 server 配置到 servers/{domain}.conf
		domainConfPath := filepath.Join(confDir, "servers", domain+".conf")
		if err := os.WriteFile(domainConfPath, []byte(req.DomainConfig), 0644); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to write domain config: %v", err))
			return
		}
		log.Printf("[Manage] Domain config deployed at %s", domainConfPath)
	} else {
		// 兜底：沿用旧逻辑
		deployNginxSSLConfig(domain)
	}

	// 重载 nginx 使配置生效。reload 失败 + confDir 是猜的(不 authoritative) → 大概率写错位置,
	// 必须让主控知道(返 500),避免老 bug:写到 /etc/nginx 但 nginx 跑 /usr/local/nginx,reload OK 200 假成功。
	// 无论配置目录是否权威,重载失败都必须返回错误,不能把未生效配置报告为成功。
	if err := reloadNginx(); err != nil {
		log.Printf("[Manage] Nginx reload after setup-ssl failed (confDir=%s authoritative=%v): %v", confDir, confDirAuthoritative, err)
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("nginx reload failed (confDir=%s authoritative=%v): %v", confDir, confDirAuthoritative, err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("SSL config deployed for %s", domain),
	})
}

// HandleNginxServersList 列出本机 nginx servers/ 目录下所有 *.conf 域名文件,
// 用于前端在添加 vless+wss 入站前检测目标域名是否已被 reality / 旧 wss 占用。
// 扫描目录:detectNginxConfDirFromBinary 拿到的权威 confDir 的 servers/ 子目录 +
// NginxSSLServerDirPaths 列表(冗余兜底 — 历史装机可能落在不同前缀)。dedup by domain。
func (h *ManageHandler) HandleNginxServersList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// 扫描目录集合 = 权威 confDir/servers + reuse_existing 的 Arcway 专属目录 +
	// 已知 fallback 路径,dedup。reuse 目录从 nginx -V 报告的 main config
	// 推导，和 setup-ssl 写入位置完全一致。
	dirs := make([]string, 0, len(constants.NginxSSLServerDirPaths)+2)
	if confDir := detectNginxConfDirFromBinary(); confDir != "" {
		dirs = append(dirs, filepath.Join(confDir, "servers"))
	}
	if runtime, err := discoverNginxReuseRuntime(); err == nil {
		dirs = append(dirs, filepath.Join(nginxReusePrivateRoot(runtime.MainConfigPath), "servers"))
	}
	dirs = append(dirs, constants.NginxSSLServerDirPaths...)

	type domainEntry struct {
		Domain  string `json:"domain"`
		Path    string `json:"path"`
		ModTime string `json:"mod_time"`
		Size    int64  `json:"size"`
	}
	seen := make(map[string]bool)
	domains := []domainEntry{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			domain := strings.ToLower(strings.TrimSuffix(e.Name(), ".conf"))
			if seen[domain] {
				continue
			}
			seen[domain] = true
			fullPath := filepath.Join(dir, e.Name())
			info, ierr := e.Info()
			if ierr != nil {
				domains = append(domains, domainEntry{Domain: domain, Path: fullPath})
				continue
			}
			domains = append(domains, domainEntry{
				Domain:  domain,
				Path:    fullPath,
				ModTime: info.ModTime().UTC().Format(time.RFC3339),
				Size:    info.Size(),
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"domains": domains,
	})
}

func (h *ManageHandler) HandleValidateSite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req struct {
		SiteType  string `json:"site_type"`
		SiteValue string `json:"site_value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SiteValue == "" {
		writeError(w, http.StatusBadRequest, "site_value is required")
		return
	}

	switch req.SiteType {
	case "static":
		indexPath := filepath.Join(req.SiteValue, "index.html")
		if _, err := os.Stat(indexPath); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"success": false,
				"message": fmt.Sprintf("index.html not found at %s", req.SiteValue),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"message": "index.html exists",
		})
	case "proxy":
		// 限定 http(s) scheme,拒绝 file:// 等;`--` 终止 flag 解析,杜绝 site_value 以 -K/-o 开头被 curl 当参数。
		if !util.IsHTTPURL(strings.TrimSpace(req.SiteValue)) {
			writeJSON(w, http.StatusOK, map[string]any{
				"success": false,
				"message": "site_value 必须是 http(s):// 地址",
			})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "5", "--", req.SiteValue)
		out, err := cmd.Output()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"success": false,
				"message": fmt.Sprintf("connection failed: %v", err),
			})
			return
		}
		code := strings.TrimSpace(string(out))
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"message": fmt.Sprintf("HTTP %s", code),
		})
	default:
		writeError(w, http.StatusBadRequest, "site_type must be 'static' or 'proxy'")
	}
}

// detectNginxConfDirFromBinary 用 `nginx -V` 拿到编译时的 conf-path,返回它的父目录。
//
// 解决的 race:`stealSelfDeployer` 在 agent 上线后 5s 触发 setup-ssl,但 install-nginx.sh 是异步跑,
// 5s 内 `/usr/local/nginx/` 可能还没建好 → 老逻辑 `os.Stat` 失败 → fallback 到 `/etc/nginx/` → 配置
// 写到那里,但 nginx 装完后实际跑的是 `/usr/local/nginx/nginx.conf`(编译路径) → 根本读不到 → 用户
// 永远看不到 ssl 配置生效。
//
// 用 nginx -V 才能拿到权威的 conf-path,不再依赖目录是否存在的快照式判断。
// 找不到二进制 / 解析失败 → 返回空串,调用方走原 stat fallback(老 agent 兼容)。
func detectNginxConfDirFromBinary() string {
	var bin string
	for _, p := range constants.NginxBinarySearchPaths {
		if path, err := exec.LookPath(p); err == nil {
			bin = path
			break
		}
	}
	if bin == "" {
		return ""
	}
	// nginx -V 把信息打到 stderr。CombinedOutput 一并捕获,简单粗暴
	out, err := exec.Command(bin, "-V").CombinedOutput()
	if err != nil {
		return ""
	}
	// 输出形如 `--conf-path=/usr/local/nginx/nginx.conf`,取出 dir 部分
	re := regexp.MustCompile(`--conf-path=(\S+)/nginx\.conf`)
	m := re.FindStringSubmatch(string(out))
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func reloadNginx() error {
	for _, bin := range constants.NginxBinarySearchPaths {
		if path, err := exec.LookPath(bin); err == nil {
			return runCommand(path, "-s", "reload")
		}
	}
	return runCommand("systemctl", "reload", "nginx")
}

func runCommand(name string, args ...string) error {
	if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %s: %w", name, string(output), err)
	}
	return nil
}

func (h *ManageHandler) HandleClearStreamPort(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req struct {
		Port      int    `json:"port"`
		NginxMode string `json:"nginx_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Port <= 0 {
		writeError(w, http.StatusBadRequest, "valid port required")
		return
	}
	requestedMode := req.NginxMode
	if strings.TrimSpace(requestedMode) == "" {
		requestedMode = h.currentNginxMode()
	}
	nginxMode, err := normalizeNginxMode(requestedMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.reusesExistingNginx() || nginxMode == constants.NginxModeReuseExisting {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":    true,
			"removed":    0,
			"files":      []string{},
			"nginx_mode": constants.NginxModeReuseExisting,
			"message":    "reuse_existing only manages Arcway HTTP include files; no Arcway stream configuration exists",
		})
		return
	}

	streamDir := filepath.Join(constants.NginxPrimaryPrefixDir, "stream_servers")
	if _, err := os.Stat(streamDir); err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"removed": 0,
			"message": "stream_servers directory not found, nothing to clean",
		})
		return
	}

	entries, err := os.ReadDir(streamDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("failed to read stream_servers: %v", err))
		return
	}

	listenPattern := fmt.Sprintf("listen %d", req.Port)
	var removed []string

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		filePath := filepath.Join(streamDir, entry.Name())
		content, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}
		if strings.Contains(string(content), listenPattern) {
			if err := os.Remove(filePath); err == nil {
				removed = append(removed, entry.Name())
				log.Printf("[Manage] Removed stream config %s (listening on port %d)", entry.Name(), req.Port)
			}
		}
	}

	if len(removed) > 0 {
		// 从 nginx.conf 中移除 stream 块
		nginxConfPath := filepath.Join(constants.NginxPrimaryPrefixDir, "nginx.conf")
		if confData, err := os.ReadFile(nginxConfPath); err == nil {
			conf := string(confData)
			streamBlock := "\nstream {\n    include stream_servers/*.conf;\n}\n"
			if cleaned := strings.Replace(conf, streamBlock, "\n", 1); cleaned != conf {
				os.WriteFile(nginxConfPath, []byte(cleaned), 0644)
				log.Printf("[Manage] Removed stream block from nginx.conf")
			}
		}

		if err := reloadNginx(); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("removed %d files but nginx reload failed: %v", len(removed), err))
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"removed": len(removed),
		"files":   removed,
		"message": fmt.Sprintf("removed %d stream config(s) listening on port %d", len(removed), req.Port),
	})
}

// DeployDefaultXrayConfigFile 仅写入内置默认配置文件，不启动 xray。
func (h *ManageHandler) DeployDefaultXrayConfigFile() {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		log.Printf("[Manage] Refusing default Xray config deployment: %v", err)
		return
	}
	h.deployDefaultXrayConfigFileLocked()
}

func (h *ManageHandler) deployDefaultXrayConfigFileLocked() {
	configPath := constants.DefaultXrayConfigPaths[0]
	if _, err := os.Stat(configPath); err == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0755); err != nil {
		log.Printf("[Manage] Failed to create xray config dir: %v", err)
		return
	}
	if err := os.WriteFile(configPath, defaultXrayConfig, 0644); err != nil {
		log.Printf("[Manage] Failed to write default xray config: %v", err)
		return
	}
	log.Printf("[Manage] Deployed default xray config to %s", configPath)
}

// DeployDefaultXrayConfig 在缺失配置时写入内置默认配置并启动 xray。
func (h *ManageHandler) DeployDefaultXrayConfig() {
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		log.Printf("[Manage] Refusing default Xray config deployment: %v", err)
		return
	}
	h.deployDefaultXrayConfigLocked()
}

func (h *ManageHandler) deployDefaultXrayConfigLocked() {
	configPath := constants.DefaultXrayConfigPaths[0]
	if _, err := os.Stat(configPath); err == nil {
		// 配置已存在，执行 EnsureXrayConfig 补齐缺失段
		result := h.ensureXrayConfigLocked()
		if result.Modified {
			log.Printf("[Manage] Xray config updated after install: added %v", result.AddedSections)
			_ = h.restartXrayLocked()
		}
		return
	}

	if err := os.MkdirAll(filepath.Dir(configPath), 0755); err != nil {
		log.Printf("[Manage] Failed to create xray config dir: %v", err)
		return
	}
	if err := os.WriteFile(configPath, defaultXrayConfig, 0644); err != nil {
		log.Printf("[Manage] Failed to write default xray config: %v", err)
		return
	}
	log.Printf("[Manage] Deployed default xray config to %s", configPath)
	_ = h.restartXrayLocked()
}

// ================== SSE 流式安装/卸载 ==================

func sseStreamCmd(w http.ResponseWriter, r *http.Request, cmd *exec.Cmd, completeMsg string) error {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return fmt.Errorf("streaming not supported")
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		sseEvent(w, flusher, map[string]string{"type": "error", "message": err.Error()})
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		sseEvent(w, flusher, map[string]string{"type": "error", "message": err.Error()})
		return err
	}

	if err := cmd.Start(); err != nil {
		sseEvent(w, flusher, map[string]string{"type": "error", "message": err.Error()})
		return err
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)

	scanStream := func(rc io.ReadCloser) {
		defer wg.Done()
		scanner := bufio.NewScanner(rc)
		scanner.Buffer(make([]byte, 256*1024), 256*1024)
		for scanner.Scan() {
			select {
			case <-r.Context().Done():
				return
			default:
			}
			mu.Lock()
			sseEvent(w, flusher, map[string]string{"type": "output", "data": scanner.Text()})
			mu.Unlock()
		}
	}

	go scanStream(stdout)
	go scanStream(stderr)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		wg.Wait()
		if err != nil {
			sseEvent(w, flusher, map[string]string{"type": "error", "message": err.Error()})
			return err
		} else {
			sseEvent(w, flusher, map[string]interface{}{"type": "complete", "success": true, "message": completeMsg})
			return nil
		}
	case <-r.Context().Done():
		_ = cmd.Process.Kill()
		// 主动关 pipe 强制 scanner.Scan 返回 — 否则子进程若 fork 了继承 pipe 写端的后台进程,
		// 两个 scanStream goroutine 会永久阻塞在 Read 上,泄漏 goroutine + fd。
		_ = stdout.Close()
		_ = stderr.Close()
		wg.Wait()
		sseEvent(w, flusher, map[string]string{"type": "error", "message": "request cancelled"})
		return r.Context().Err()
	}
}

func sseEvent(w http.ResponseWriter, flusher http.Flusher, data interface{}) {
	b, _ := json.Marshal(data)
	fmt.Fprintf(w, "data: %s\n\n", b)
	flusher.Flush()
}

func (h *ManageHandler) HandleXrayInstallStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	targetVersion, err := decodeXrayInstallRequest(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Xray installation blocked: "+err.Error())
		return
	}
	if targetVersion == "" {
		log.Printf("[Manage] Starting latest Xray install (stream)...")
	} else {
		log.Printf("[Manage] Starting Xray %s install (stream)...", targetVersion)
	}
	cmd := newXrayInstallCommand(r.Context(), targetVersion)
	if err := sseStreamCmd(w, r, cmd, "Xray installed successfully"); err != nil {
		log.Printf("[Manage] Xray stream installation failed: %v", err)
		return
	}

	// 安装完成后下发默认配置
	h.deployDefaultXrayConfigLocked()
}

func (h *ManageHandler) HandleXrayRemoveStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Xray removal blocked: "+err.Error())
		return
	}
	log.Printf("[Manage] Starting Xray remove (stream)...")
	cmd := exec.CommandContext(r.Context(), "bash", "-c",
		`bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ remove`)
	cmd.Env = os.Environ()
	sseStreamCmd(w, r, cmd, "Xray removed successfully")
}

func (h *ManageHandler) HandleNginxInstallStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if h.rejectExternalNginxMutation(w) {
		return
	}
	if nginxInstalling.Load() {
		writeError(w, http.StatusConflict, "Nginx installation already in progress")
		return
	}
	nginxInstalling.Store(true)
	defer nginxInstalling.Store(false)

	domain := r.URL.Query().Get("domain")

	log.Printf("[Manage] Starting Nginx install (stream)...")
	cmd := exec.CommandContext(r.Context(), "bash", "-c",
		`set -e; SCRIPT=$(mktemp); curl -fsSL https://raw.githubusercontent.com/violetaini/relaydock/main/install-nginx.sh -o "$SCRIPT"; bash "$SCRIPT"; rm -f "$SCRIPT"`)
	cmd.Env = os.Environ()
	sseStreamCmd(w, r, cmd, "Nginx installed successfully")

	if domain != "" {
		deployNginxSSLConfig(domain)
	}
}

func (h *ManageHandler) HandleNginxRemoveStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if h.rejectExternalNginxMutation(w) {
		return
	}
	log.Printf("[Manage] Starting Nginx remove (stream)...")
	cmd := exec.CommandContext(r.Context(), "bash", "-c",
		`curl -fsSL https://raw.githubusercontent.com/violetaini/relaydock/main/uninstall-nginx.sh | bash -s -- -y`)
	cmd.Env = os.Environ()
	sseStreamCmd(w, r, cmd, "Nginx removed successfully")
}

func defaultAgentUpgradeReleaseResolver(ctx context.Context, currentVersion string) (string, error) {
	client := &http.Client{Timeout: agentUpgradeMetadataTimeout}
	return resolveAgentUpgradeRelease(ctx, client, agentLatestReleaseAPIURL, currentVersion)
}

// resolveAgentUpgradeRelease obtains an immutable GitHub release tag before an
// upgrade script starts. Both the metadata and versions are validated so a
// missing or malformed response cannot turn into a replacement attempt.
func resolveAgentUpgradeRelease(ctx context.Context, client *http.Client, releaseAPIURL, currentVersion string) (string, error) {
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, agentUpgradeMetadataMaxBytes))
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

func (h *ManageHandler) HandleAgentUpgradeStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	resolver := h.agentUpgradeReleaseResolver
	if resolver == nil {
		resolver = defaultAgentUpgradeReleaseResolver
	}
	releaseTag, err := resolver(r.Context(), version.Version)
	if err != nil {
		log.Printf("[Manage] Refusing Agent upgrade: %v", err)
		writeError(w, http.StatusConflict, "Refusing Agent upgrade: "+err.Error())
		return
	}
	log.Printf("[Manage] Starting Agent upgrade (stream) to %s...", releaseTag)
	// 升级流程:
	//   1. 脚本里只做"下载 + 校验 + 替换二进制",不再嵌入 `systemctl restart`
	//      (旧实现把 systemctl restart 放在 nohup bash 里,bash 在 relaydock-agent.service 的 cgroup,
	//       systemd 杀 cgroup 时把 bash 也杀掉,/tmp 文件不会清理,且偶发不重启 — 见 port/xray_mode 切换
	//       同款问题的修复)
	//   2. 脚本退出 → sseStreamCmd 收到 complete → goroutine 里 os.Exit(0)
	//   3. systemd Restart=always 拉起新二进制(/usr/local/bin/relaydock-agent 已经被脚本里的 cp 覆盖)
	script := agentUpgradeScript
	script = strings.ReplaceAll(script, "__AGENT_RELEASE_TAG__", releaseTag)
	// 整个升级流程兜底超时 5 分钟 — 包括 GitHub 下载、二进制写入、SSE 流。
	// 之前没设上限,sseStreamCmd 卡在 cmd.Wait + SSE 写之间能挂 2+ 天不释放 handler 协程
	// (us-a.2ha.me 实例:"Starting Agent upgrade" 日志后再无任何后续日志,goroutine 永久泄漏)。
	// CommandContext 收到 cancel 会 SIGKILL bash,sseStreamCmd 在 r.Context().Done() 分支返回,
	// streamDone 写 false → 日志 "script failed" → handler 干净退出。
	upgradeCtx, upgradeCancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer upgradeCancel()
	cmdReq := r.Clone(upgradeCtx)
	selfPath, pathErr := os.Executable()
	if pathErr != nil {
		writeError(w, http.StatusInternalServerError, "Cannot locate running Agent executable")
		return
	}
	cmd := exec.CommandContext(upgradeCtx, "bash", "-c", script)
	cmd.Env = append(os.Environ(), "RELAYDOCK_UPGRADE_SELF="+selfPath)
	// sseStreamCmd 内部 Wait() 完命令才返回,所以 script 成功跑完(包括 cp 替换二进制)后这里才走到下面
	// 用 channel 让 sseStreamCmd 阻塞期间不退出,完成后 os.Exit。
	streamDone := make(chan bool, 1)
	go func() {
		sseStreamCmd(w, cmdReq, cmd, "Agent upgraded, restarting...")
		streamDone <- (cmd.ProcessState != nil && cmd.ProcessState.Success())
	}()
	var success bool
	select {
	case success = <-streamDone:
	case <-time.After(6 * time.Minute):
		// 超过 sseStreamCmd 自身应该在 upgradeCtx (5min) 后退出的时间,仍未结束 → 强制兜底
		log.Printf("[Manage] Agent upgrade hard timeout (>6min); abandoning goroutine and giving up")
		upgradeCancel()
		return
	}
	if !success {
		log.Printf("[Manage] Agent upgrade script failed; not exiting")
		return
	}
	// 升级完成后:不调 os.Exit,而是 syscall.Exec 把当前进程"原地替换"成新 binary。
	// 优势 — 跟 supervisor 解耦:
	//   - PID 不变 → systemd / supervise-daemon 看不到子进程退出 → 不会触发 restart → 没有
	//     "supervisor respawn 抢 socket"的 race(OpenRC supervise-daemon 上特别明显:
	//      rc-service restart 自己都能因为 respawn_delay race 创出双开,何况升级路径)
	//   - 不需要 self-respawn fork → 没有"自己 fork 一个 + supervisor 又来一个"双开
	//   - 唯一的副作用:embedded xray 在 exec 那一刹那一起死,新 binary 启动时重读 config 重建。
	//     已经是升级的预期行为。
	//
	// 500ms 让 SSE complete 真的送到客户端。失败兜底 os.Exit。
	go func() {
		time.Sleep(500 * time.Millisecond)
		binPath, err := os.Executable()
		if err != nil || binPath == "" {
			binPath = "/usr/local/bin/relaydock-agent"
		}
		log.Printf("[Manage] Self-exec %s after upgrade (PID unchanged, no supervisor restart needed)", binPath)
		if execErr := syscall.Exec(binPath, os.Args, os.Environ()); execErr != nil {
			// 极端情况(binary 被删 / 权限错误)走老退出路径让 supervisor 拉起
			log.Printf("[Manage] Self-exec failed: %v; falling back to exit and let supervisor restart", execErr)
			os.Exit(0)
		}
		// 正常情况下 syscall.Exec 永远不返回。代码到这里说明返回 nil 又没 exec 成功(几乎不可能),兜底退出。
		os.Exit(0)
	}()
}

// someoneWillRestartAgent 判断当前 agent 退出后是否有外部 supervisor 会自动拉起新进程。
// 任一命中即返回 true,scheduleSelfRespawn 应跳过 — 否则会跟 supervisor 双开抢端口,
// 出现"两个 relaydock-agent 进程同时启动 → 一个 bind 失败循环退出 → 持续 flap"的现象。
//
// 识别顺序:
//  1. systemd:/run/systemd/system 存在 + systemctl is-active relaydock-agent
//  2. OpenRC / runit / s6:agent 的父进程是已知 supervisor(supervise-daemon / runsv / s6-supervise)
func someoneWillRestartAgent() bool {
	// 1) systemd
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if out, err := exec.Command("systemctl", "is-active", "relaydock-agent").Output(); err == nil {
			if strings.TrimSpace(string(out)) == "active" {
				return true
			}
		}
	}
	// 2) 父进程是已知 supervisor — 兜住 LXC + OpenRC supervise-daemon、runit、s6 等场景
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", os.Getppid())); err == nil {
		name := strings.TrimSpace(string(data))
		switch name {
		case "supervise-daemon", "runsv", "s6-supervise":
			return true
		}
	}
	return false
}

// scheduleSelfRespawn 在当前进程退出前 fork 一个完全脱离的子进程,
// 子进程 sleep 2s 后 exec 新二进制(此时旧进程已退出,端口可用)。
// Setsid 让子进程脱离当前会话/进程组,父进程退出后不会被收走。
func scheduleSelfRespawn() {
	if len(os.Args) == 0 {
		log.Printf("[Manage] self-respawn: os.Args empty, skip")
		return
	}
	// 用 /bin/sh 包一层 sleep + exec,确保旧进程退出释放端口后再启动新进程。
	// 单引号包路径 / 参数 — 防 shell 元字符;若参数本身含单引号,exec 会失败但 systemd 路径也会同样失败,极少见。
	quoted := make([]string, len(os.Args))
	for i, a := range os.Args {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	script := "sleep 2; exec " + strings.Join(quoted, " ")
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		log.Printf("[Manage] self-respawn: start failed: %v", err)
		return
	}
	log.Printf("[Manage] self-respawn: detached pid=%d will exec new binary in 2s", cmd.Process.Pid)
}

func (h *ManageHandler) HandleAgentUninstallStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	writeError(w, http.StatusGone, "Legacy Agent uninstall is disabled; use /api/child/agent/uninstall-v2")
}

// HandleLimiter 处理 POST /api/child/limiter，用于直接配置嵌入式 Xray 的限速。
func (h *ManageHandler) HandleLimiter(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if !strings.EqualFold(h.xrayMode, "embedded") || h.embeddedXray == nil {
		writeError(w, http.StatusBadRequest, "Not in embedded mode")
		return
	}

	var req struct {
		InboundTag         string `json:"inbound_tag"`
		NodeLimit          uint64 `json:"node_limit"`
		InboundSharedLimit bool   `json:"inbound_shared_limit,omitempty"`
		Users              []struct {
			UID         int    `json:"uid"`
			Email       string `json:"email"`
			SpeedLimit  uint64 `json:"speed_limit"`
			DeviceLimit int    `json:"device_limit"`
			ConnGroup   string `json:"conn_group,omitempty"`
			Denied      bool   `json:"denied,omitempty"`
		} `json:"users"`
		WireGuardPeers []struct {
			Address string `json:"address"`
			Email   string `json:"email"`
		} `json:"wireguard_peers,omitempty"`
		AutoSpeedRules []embedded.AutoSpeedLimitRule `json:"auto_speed_rules,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	users := make([]limiter.UserInfo, len(req.Users))
	for i, u := range req.Users {
		users[i] = limiter.UserInfo{
			UID:         u.UID,
			Email:       u.Email,
			SpeedLimit:  u.SpeedLimit,
			DeviceLimit: u.DeviceLimit,
			ConnGroup:   u.ConnGroup,
			Denied:      u.Denied,
		}
	}
	wgPeers := make([]limiter.WireGuardPeerUser, len(req.WireGuardPeers))
	for i, p := range req.WireGuardPeers {
		wgPeers[i] = limiter.WireGuardPeerUser{
			Address: p.Address,
			Email:   p.Email,
		}
	}
	snapshot := limiter.PersistentInboundSnapshot{
		InboundTag:         req.InboundTag,
		NodeLimit:          req.NodeLimit,
		InboundSharedLimit: req.InboundSharedLimit,
		Users:              users,
		WireGuardPeers:     wgPeers,
	}
	var runtimeLimiter *limiter.Limiter
	if err := limiter.PersistAndApplyInboundSnapshot(snapshot, func() error {
		runtimeLimiter = h.embeddedXray.GetLimiter()
		if runtimeLimiter == nil {
			return errors.New("limiter not available")
		}
		runtimeLimiter.SyncInboundLimiterWithSharedLimit(req.InboundTag, req.NodeLimit, req.InboundSharedLimit, users, wgPeers...)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Persist limiter state: %v", err))
		return
	}

	if monitor := h.embeddedXray.GetSpeedMonitor(); monitor != nil {
		monitor.SetLimiter(runtimeLimiter)
		monitor.UpdateTagRules(req.InboundTag, req.AutoSpeedRules)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
}

// HandleSwitchXrayMode 处理 POST /api/child/agent/switch-xray-mode。
// 切换 xray_mode（embedded↔external），更新 config.yaml 并自重启 agent。
func (h *ManageHandler) HandleSwitchXrayMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req struct {
		XrayMode string `json:"xray_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if req.XrayMode != "external" && req.XrayMode != "embedded" {
		writeError(w, http.StatusBadRequest, "xray_mode must be 'external' or 'embedded'")
		return
	}

	if h.configPath == "" {
		writeError(w, http.StatusInternalServerError, "Config path not set")
		return
	}
	if req.XrayMode == "external" {
		if err := h.preflightExternalXray(); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
	}
	h.inboundsMu.Lock()
	defer h.inboundsMu.Unlock()
	if err := h.ensureInboundMutationFencesLocked(); err != nil {
		writeError(w, http.StatusConflict, "Xray mode switch blocked: "+err.Error())
		return
	}

	// 读取当前 config.yaml
	data, err := os.ReadFile(h.configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Read config: %v", err))
		return
	}

	// 更新 xray_mode 行
	lines := strings.Split(string(data), "\n")
	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "xray_mode:") {
			lines[i] = "xray_mode: " + req.XrayMode
			found = true
			break
		}
	}
	if !found {
		lines = append(lines, "xray_mode: "+req.XrayMode)
	}

	if err := os.WriteFile(h.configPath, []byte(strings.Join(lines, "\n")), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Write config: %v", err))
		return
	}
	log.Printf("[Manage] Config updated: xray_mode=%s", req.XrayMode)

	// 先回复成功，再延迟自重启
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("Switching to %s mode, agent restarting...", req.XrayMode),
	})

	// 刷出响应后再重启
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// 不用 exec systemctl restart(同进程 fork 偶发不释放/不退出导致一个 PID 占多个端口);
	// 直接 os.Exit,systemd Restart=always 拉起新实例读新 xray_mode。
	go func() {
		time.Sleep(500 * time.Millisecond)
		log.Printf("[Manage] Exiting for xray_mode switch to %s (systemd will restart)", req.XrayMode)
		os.Exit(0)
	}()
}

// HandleSwitchListenPort 处理 POST /api/child/agent/switch-listen-port。
// 改 config.yaml 的 listen_port + 重启 agent。重启后 agent 用新端口监听,
// 主控下次重连按 server.ListenPort 自动用新端口。
func (h *ManageHandler) HandleSwitchListenPort(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req struct {
		ListenPort int `json:"listen_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	// 0 表示恢复默认(删除 listen_port 行,agent 用内置 23889);1024-65535 才作为有效端口
	if req.ListenPort != 0 && (req.ListenPort < 1024 || req.ListenPort > 65535) {
		writeError(w, http.StatusBadRequest, "listen_port must be 0 or in 1024-65535")
		return
	}
	if h.configPath == "" {
		writeError(w, http.StatusInternalServerError, "Config path not set")
		return
	}

	// 历史上这里用 net.Listen 做"预检",但同进程内打开+关闭监听存在 Go runtime / 内核
	// epoll 句柄残留的边界情况 — 一旦后续 systemctl 重启没成功(D-Bus / unit 名异常 / 静默 fail),
	// 老 agent 进程就会保留两个 LISTEN(原端口 + 预检端口),反映到外面就是 "同 PID 占两个端口"。
	// 改为"信任 + 重试":只校验数字范围,写 config,然后 os.Exit 让 systemd 拉起新实例;
	// 新实例 bind 失败由 main 里的 listenWithRetry 兜底(EADDRINUSE 重试 6 次每次 2s)。

	data, err := os.ReadFile(h.configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Read config: %v", err))
		return
	}

	lines := strings.Split(string(data), "\n")
	out := make([]string, 0, len(lines)+1)
	found := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "listen_port:") {
			if req.ListenPort > 0 {
				out = append(out, fmt.Sprintf("listen_port: \"%d\"", req.ListenPort))
				found = true
			}
			// req.ListenPort == 0 时直接丢弃这一行(恢复默认)
			continue
		}
		out = append(out, line)
	}
	if !found && req.ListenPort > 0 {
		out = append(out, fmt.Sprintf("listen_port: \"%d\"", req.ListenPort))
	}

	if err := os.WriteFile(h.configPath, []byte(strings.Join(out, "\n")), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Write config: %v", err))
		return
	}
	log.Printf("[Manage] Config updated: listen_port=%d", req.ListenPort)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("Listen port set to %d, agent restarting...", req.ListenPort),
	})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// 不用 exec.Command 跑 systemctl restart —— 同进程内 fork + 子进程继承 FD + systemctl 静默失败
	// 这一串组合会导致老 agent 没死,新端口又被预检/重启循环里某个步骤额外绑上,出现"同 PID 两个 LISTEN"。
	// 直接 os.Exit(0):systemd 的 Restart=always 会在 RestartSec 后拉起新实例,新实例读 config.yaml 的新端口绑定。
	go func() {
		time.Sleep(500 * time.Millisecond)
		log.Printf("[Manage] Exiting for listen_port switch to %d (systemd will restart)", req.ListenPort)
		os.Exit(0)
	}()
}

// HandleUpdateMasterURL 处理 POST /api/child/agent/update-master-url。
// 更新 config.yaml 中的 master_url 并重启 agent。
func (h *ManageHandler) HandleUpdateMasterURL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !h.authenticate(r) {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req struct {
		MasterURL string `json:"master_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.MasterURL == "" {
		writeError(w, http.StatusBadRequest, "master_url required")
		return
	}
	normalizedMasterURL, err := normalizeMasterURL(req.MasterURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid master_url: "+err.Error())
		return
	}
	req.MasterURL = normalizedMasterURL

	if h.configPath == "" {
		writeError(w, http.StatusInternalServerError, "Config path not set")
		return
	}

	data, err := os.ReadFile(h.configPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Read config: %v", err))
		return
	}

	lines := strings.Split(string(data), "\n")
	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "master_url:") {
			current := strings.TrimSpace(strings.TrimPrefix(trimmed, "master_url:"))
			current = strings.Trim(current, `"'`)
			if sameMasterURL(current, req.MasterURL) {
				h.SetMasterURL(req.MasterURL)
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"success":   true,
					"unchanged": true,
					"message":   "master_url already up to date",
				})
				return
			}
			lines[i] = "master_url: " + req.MasterURL
			found = true
			break
		}
	}
	if !found {
		lines = append(lines, "master_url: "+req.MasterURL)
	}

	if err := os.WriteFile(h.configPath, []byte(strings.Join(lines, "\n")), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Write config: %v", err))
		return
	}
	h.SetMasterURL(req.MasterURL)
	log.Printf("[Manage] Config updated: master_url=%s", req.MasterURL)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("master_url updated to %s, agent restarting...", req.MasterURL),
	})

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// 不用 exec systemctl restart;直接 os.Exit,systemd Restart=always 拉起新实例。
	go func() {
		time.Sleep(500 * time.Millisecond)
		log.Printf("[Manage] Exiting for master_url update (systemd will restart)")
		os.Exit(0)
	}()
}

func normalizeMasterURL(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" || !util.NoControlChars(value) {
		return "", fmt.Errorf("must be a non-empty URL without control characters")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("parse URL: %w", err)
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("scheme must be http or https")
	}
	if parsed.User != nil {
		return "", fmt.Errorf("credentials are not allowed")
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return "", fmt.Errorf("host is required")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("query and fragment are not allowed")
	}
	port := parsed.Port()
	if (parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443") {
		port = ""
	}
	if net.ParseIP(hostname) != nil && strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
	}
	parsed.Host = hostname
	if port != "" {
		parsed.Host += ":" + port
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = strings.TrimRight(parsed.RawPath, "/")
	return parsed.String(), nil
}

func sameMasterURL(left, right string) bool {
	normalizedLeft, leftErr := normalizeMasterURL(left)
	normalizedRight, rightErr := normalizeMasterURL(right)
	return leftErr == nil && rightErr == nil && normalizedLeft == normalizedRight
}

// preflightExternalXray only verifies that the user-managed binary exists.
// Installation is intentionally restricted to the explicit quick-install API.
func (h *ManageHandler) preflightExternalXray() error {
	lookPath := h.externalXrayLookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if _, err := lookPath("xray"); err != nil {
		return fmt.Errorf("external Xray is not installed; install it explicitly before switching modes")
	}
	return nil
}

// ClassifyRulePriority 把单条 routing rule 按 marktag/outboundTag 归类成优先级,数字越小越靠前:
//
//	-1 - 偷自己伪装站回落(outboundTag = "nginx",tunnel-in + domain → nginx),必须置于最前
//	 0 - 端口转发(outboundTag 以 "tunnel-" 开头),xray 按序匹配,必须置顶以免被下游 routed/warp/api 截胡
//	 1 - user 私有 routed 出站(marktag = "routed:<shortID>:u<username>:<labelSlug>",4 段)
//	 2 - admin 共享 routed 出站(marktag = "routed:<shortID>:<labelSlug>",3 段)
//	 3 - 家宽常用 / 测速分流 两个快捷预设(marktag 白名单匹配)
//	 4 - 其他规则(空 marktag、自定义、ban_bt / fix_openai / warp_anti_china 等,含 tunnel-in→direct catch-all)
//
// 段数判断稳:simpleSlug 把非 [a-z0-9-] 全换成 -,labelSlug 不含冒号,所以
// "routed:" 前缀 + ":" 段数 = 3 或 4 可唯一区分 admin vs user。
// 不依赖 ":u" 前缀 — 避免 admin 起 label 叫 "unlock" 时被误判成 user。
// outboundTag = "tunnel-*" 是 RelayDock 端口转发的命名约定(见前端 inbound-wizard generateTunnelTag),
// 单独提到 priority 0 是因为 xray routing 按数组顺序短路匹配,这类规则若被 routed/warp 截胡,
// 端口转发的语义就丢了。注意 "tunnel-in" 是 inboundTag(伪装入站),不会出现在 outboundTag,排除安全。
//
// nginx 回落规则给 -1(最前):它是 tunnel-in 入站上按 domain 命中的伪装站回落。default 模板里
// tunnel-in→direct catch-all(无 domain,priority 4)排在前面,若 nginx 规则被 mergeRouting append 到
// 其后,xray 短路匹配会让伪装域名永远走 direct → nginx 规则失效。置于最前既保证功能,又与主控
// addWebsiteTunnelConfig 的 prepend-to-head 落点一致 → 重启后 config 字节不变、不再误报「配置漂移」。
func ClassifyRulePriority(rule map[string]interface{}) int {
	if rule == nil {
		return 4
	}
	if outboundTag, _ := rule["outboundTag"].(string); outboundTag == "nginx" {
		return -1
	}
	if outboundTag, _ := rule["outboundTag"].(string); strings.HasPrefix(outboundTag, "tunnel-") {
		return 0
	}
	marktag, _ := rule["marktag"].(string)
	if strings.HasPrefix(marktag, "routed:") {
		parts := strings.Split(marktag, ":")
		switch len(parts) {
		case 4:
			return 1 // routed:<id>:u<user>:<label>
		case 3:
			return 2 // routed:<id>:<label>
		}
		// 段数不匹配:可能是老格式 / 异常 marktag,降级到 admin 等级,不当 user 优待
		return 2
	}
	switch marktag {
	case "home_broadband_warp", "speedtest_warp":
		return 3
	}
	return 4
}

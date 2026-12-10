package config

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/violetaini/relaydock-agent/internal/constants"
	"github.com/violetaini/relaydock-agent/internal/discovery"
	"github.com/violetaini/relaydock-agent/internal/securechan"

	"gopkg.in/yaml.v3"
)

const AgentUserAgent = constants.AgentUserAgent

// FlexBool 是宽容的布尔:除 true/false 外还接受 1/0、"1"/"0"、yes/no、on/off。
//
// 为什么不能直接用 bool:agent 自己的 persistConfigField 曾把 xray_authorized 写成 `1`(int),
// 而字段类型是 *bool —— **自己写进去的值自己读不回来**。重启即
// `cannot unmarshal !!int '1' into bool`,systemd 无限重启(现场见过重启计数 900+)。
//
// 写入侧已改成写 true/false,但存量机器上的 config.yaml 里仍是 `1`,而且 agent 已经崩了、
// 主控推不动它,只能靠读取侧兼容才能自愈——否则每台机器都得人工 SSH 改文件。
type FlexBool bool

func (b *FlexBool) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("期望标量布尔值,得到 %v", node.Kind)
	}
	switch strings.ToLower(strings.TrimSpace(node.Value)) {
	case "1", "true", "yes", "y", "on", "t":
		*b = true
	case "0", "false", "no", "n", "off", "f", "", "~", "null":
		*b = false
	default:
		return fmt.Errorf("无法解析为布尔值: %q", node.Value)
	}
	return nil
}

// MarshalYAML 始终输出规范的 true/false,避免再写出歧义值。
func (b FlexBool) MarshalYAML() (interface{}, error) { return bool(b), nil }

// Bool 安全解引用:nil 时返回 def。
func (b *FlexBool) Bool(def bool) bool {
	if b == nil {
		return def
	}
	return bool(*b)
}

// Config 保存 agent 的运行配置。
const XrayModeProbe = "probe"

type Config struct {
	MasterURL             string        `yaml:"master_url"`
	Token                 string        `yaml:"token"`
	ConnectionMode        string        `yaml:"connection_mode"`
	ListenPort            string        `yaml:"listen_port"`
	XrayMode              string        `yaml:"xray_mode"` // "embedded" (default) or "probe"
	PreserveXrayConfig    bool          `yaml:"preserve_xray_config"`
	NginxMode             string        `yaml:"nginx_mode"` // "managed" (default) or "reuse_existing"
	StealMode             string        `yaml:"steal_mode"` // "", "tunnel", "fallback"
	XrayServers           []XrayServer  `yaml:"xray_servers"`
	TrafficReportInterval time.Duration `yaml:"traffic_report_interval"`
	SpeedReportInterval   time.Duration `yaml:"speed_report_interval"`
	RestartMethod         string        `yaml:"restart_method"`
	RestartCommand        string        `yaml:"restart_command"`
	MasterPublicKey       string        `yaml:"master_public_key"`
	LogPath               string        `yaml:"log_path"` // 日志文件路径，默认 /var/log/relaydock-agent/relaydock-agent.log
	// HidePortOnWS 开启时:WS 连接可用期间关闭入站监听端口(隐藏 agent),WS 断开时立即重开以保证
	// 主控 HTTP/pull 回退可达。*bool 区分"未配置"(默认 true)与显式 false。
	HidePortOnWS *FlexBool `yaml:"hide_port_on_ws"`
	// XrayAuthorized 是主控下发的「面板托管入站授权」状态:false 时 agent 通过 Xray
	// runtime API 暂停 RelayDock-owned inbounds,不停止整个 Xray 进程。
	// 主控通过 config_update 下发并由 agent 落盘,重启时据此重新同步托管 inbound。
	// 字段名为兼容既有配置而保留为 xray_authorized。
	// *bool 区分"未配置/首次启动"(nil = 默认授权,先跑)与主控显式判定的 true/false。
	XrayAuthorized *FlexBool `yaml:"xray_authorized"`
}

// DefaultLogPath 是 agent 日志文件默认路径（lumberjack 在同目录轮转生成备份）。
const DefaultLogPath = "/var/log/relaydock-agent/relaydock-agent.log"

// XrayAccessLogPathFor 返回内嵌 xray 的 access log 路径,与 agent 日志同目录。
//
// 为什么要独立文件:内嵌模式下 xray access log 默认直写进程 stdout,被 systemd 收进
// relaydock-agent unit —— 面板「查看 xray 日志」查的是 journalctl -u xray(不存在的 unit),
// 所以看不到连接日志。改让 xray 把 access log 落这个文件,面板直接读它,不依赖 systemd,
// Docker 部署也能读。轮转由 agent 侧 copytruncate 负责(xray 用 O_APPEND,truncate 后无空洞)。
func XrayAccessLogPathFor(agentLogPath string) string {
	if agentLogPath == "" {
		agentLogPath = DefaultLogPath
	}
	return filepath.Join(filepath.Dir(agentLogPath), "xray-access.log")
}

// XrayServer 表示本机 Xray 节点配置。
type XrayServer struct {
	Name       string `yaml:"name"`
	ConfigPath string `yaml:"config_path"`
	ConfDir    string `yaml:"conf_dir"`
}

// DefaultXrayConfigPaths 是默认的 Xray 配置搜索路径。
var DefaultXrayConfigPaths = append([]string(nil), constants.DefaultXrayConfigPaths...)

// 从 YAML 文件加载配置。
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, err
	}

	config.applyDefaults()
	return &config, nil
}

// 从环境变量构造配置（不含默认值，用于 Merge）。
func fromEnvRaw() *Config {
	config := &Config{
		MasterURL:       os.Getenv("RELAYDOCK_MASTER_URL"),
		Token:           os.Getenv("RELAYDOCK_TOKEN"),
		ConnectionMode:  os.Getenv("RELAYDOCK_CONNECTION_MODE"),
		ListenPort:      os.Getenv("RELAYDOCK_LISTEN_PORT"),
		XrayMode:        os.Getenv("RELAYDOCK_XRAY_MODE"),
		NginxMode:       os.Getenv("RELAYDOCK_NGINX_MODE"),
		RestartMethod:   os.Getenv("RELAYDOCK_RESTART_METHOD"),
		RestartCommand:  os.Getenv("RELAYDOCK_RESTART_COMMAND"),
		MasterPublicKey: os.Getenv("RELAYDOCK_MASTER_PUBLIC_KEY"),
		LogPath:         os.Getenv("RELAYDOCK_LOG_PATH"),
	}

	if xrayConfig := os.Getenv("RELAYDOCK_XRAY_CONFIG"); xrayConfig != "" {
		server := XrayServer{Name: "primary", ConfigPath: xrayConfig}
		if confDir := os.Getenv("RELAYDOCK_XRAY_CONFDIR"); confDir != "" {
			server.ConfDir = confDir
		}
		config.XrayServers = []XrayServer{server}
	}

	if interval := os.Getenv("RELAYDOCK_TRAFFIC_INTERVAL"); interval != "" {
		if d, err := time.ParseDuration(interval); err == nil {
			config.TrafficReportInterval = d
		}
	}
	if interval := os.Getenv("RELAYDOCK_SPEED_INTERVAL"); interval != "" {
		if d, err := time.ParseDuration(interval); err == nil {
			config.SpeedReportInterval = d
		}
	}
	if v := os.Getenv("RELAYDOCK_HIDE_PORT_ON_WS"); v != "" {
		b := FlexBool(v == "1" || v == "true")
		config.HidePortOnWS = &b
	}

	return config
}

// 从环境变量构造完整配置（含默认值，独立使用时调用）。
func FromEnv() *Config {
	config := fromEnvRaw()
	config.applyDefaults()
	return config
}

// MergeEnv 将环境变量覆盖到已加载的文件配置上，只覆盖环境变量中实际设置的字段。
func (c *Config) MergeEnv() {
	c.Merge(fromEnvRaw())
}

// 合并环境变量配置到文件配置（环境变量优先）。
func (c *Config) Merge(env *Config) {
	if env.MasterURL != "" {
		c.MasterURL = env.MasterURL
	}
	if env.Token != "" {
		c.Token = env.Token
	}
	if env.ConnectionMode != "" {
		c.ConnectionMode = env.ConnectionMode
	}
	if env.ListenPort != "" {
		c.ListenPort = env.ListenPort
	}
	if env.XrayMode != "" {
		c.XrayMode = env.XrayMode
	}
	if env.NginxMode != "" {
		c.NginxMode = env.NginxMode
	}
	if len(env.XrayServers) > 0 {
		c.XrayServers = env.XrayServers
	}
	if env.TrafficReportInterval > 0 {
		c.TrafficReportInterval = env.TrafficReportInterval
	}
	if env.SpeedReportInterval > 0 {
		c.SpeedReportInterval = env.SpeedReportInterval
	}
	if env.RestartMethod != "" {
		c.RestartMethod = env.RestartMethod
	}
	if env.RestartCommand != "" {
		c.RestartCommand = env.RestartCommand
	}
	if env.MasterPublicKey != "" {
		c.MasterPublicKey = env.MasterPublicKey
	}
	if env.LogPath != "" {
		c.LogPath = env.LogPath
	}
	if env.HidePortOnWS != nil {
		c.HidePortOnWS = env.HidePortOnWS
	}
}

// 为空字段填充默认值。
func (c *Config) applyDefaults() {
	if c.ConnectionMode == "" {
		c.ConnectionMode = constants.ConnectionModeAuto
	}
	if c.ListenPort == "" {
		c.ListenPort = constants.DefaultListenPort
	}
	if c.TrafficReportInterval == 0 {
		c.TrafficReportInterval = constants.DefaultTrafficReportInterval
	}
	if c.SpeedReportInterval == 0 {
		c.SpeedReportInterval = constants.DefaultSpeedReportInterval
	}
	if c.RestartMethod == "" {
		c.RestartMethod = "auto"
	}
	if c.XrayMode == "" {
		c.XrayMode = "embedded"
	}
	if c.NginxMode == "" {
		c.NginxMode = constants.NginxModeManaged
	}
	if c.LogPath == "" {
		c.LogPath = DefaultLogPath
	}
	if c.HidePortOnWS == nil {
		v := FlexBool(true)
		c.HidePortOnWS = &v
	}

	if c.XrayMode == XrayModeProbe {
		c.XrayServers = nil
	} else if len(c.XrayServers) == 0 {
		c.XrayServers = c.discoverXrayServers()
	}
}

// 通过 3-tier 方式发现 Xray 配置。
func (c *Config) discoverXrayServers() []XrayServer {
	p := discovery.Discover()
	if p.ConfigPath != "" || p.ConfDir != "" {
		server := XrayServer{
			Name:       "xray-1",
			ConfigPath: p.ConfigPath,
			ConfDir:    p.ConfDir,
		}
		log.Printf("[Config] Auto-discovered xray: config=%s confdir=%s", p.ConfigPath, p.ConfDir)
		return []XrayServer{server}
	}
	return nil
}

// 校验配置是否合法。
func (c *Config) Validate() error {
	if c.XrayMode != "embedded" && c.XrayMode != XrayModeProbe {
		return fmt.Errorf("xray_mode must be %q or %q", "embedded", XrayModeProbe)
	}
	if c.XrayMode == XrayModeProbe {
		if err := c.ValidateEncryptedWebSocket(); err != nil {
			return fmt.Errorf("probe mode: %w", err)
		}
	}
	if c.NginxMode != constants.NginxModeManaged && c.NginxMode != constants.NginxModeReuseExisting {
		return fmt.Errorf("nginx_mode must be %q or %q", constants.NginxModeManaged, constants.NginxModeReuseExisting)
	}
	if c.ConnectionMode != constants.ConnectionModePull && c.Token == "" {
		// 兼容空 token，实际仅拉取模式可正常工作
	}
	return nil
}

func (c *Config) ValidateEncryptedWebSocket() error {
	masterURL, err := url.Parse(c.MasterURL)
	if err != nil || masterURL.Scheme != "https" || masterURL.Hostname() == "" || masterURL.User != nil {
		return fmt.Errorf("an HTTPS master_url is required")
	}
	if c.ConnectionMode != "websocket" || c.Token == "" {
		return fmt.Errorf("WebSocket and an enrollment token are required")
	}
	if _, err := securechan.ParsePublicKey(c.MasterPublicKey); err != nil {
		return fmt.Errorf("a valid master_public_key is required: %w", err)
	}
	return nil
}

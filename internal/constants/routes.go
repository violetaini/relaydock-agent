package constants

const (
	PathHealth = "/health"
)

const (
	PathChildTraffic      = "/api/child/traffic"
	PathChildSpeed        = "/api/child/speed"
	PathChildServiceStats = "/api/child/services/status"
	PathChildServiceCtl   = "/api/child/services/control"
	PathChildXrayInstall  = "/api/child/xray/install"
	PathChildXrayRemove   = "/api/child/xray/remove"
	PathChildXrayConfig   = "/api/child/xray/config"
	PathChildXraySysCfg   = "/api/child/xray/system-config"
	PathChildXrayCfgFiles = "/api/child/xray/config-files"
	PathChildXrayTestCfg  = "/api/child/xray/test-config"
	PathChildNginxInstall = "/api/child/nginx/install"
	PathChildNginxRemove  = "/api/child/nginx/remove"
	PathChildNginxConfig  = "/api/child/nginx/config"
	PathChildNginxCfgFile = "/api/child/nginx/config-files"
	PathChildSystemInfo   = "/api/child/system/info"
	// PathChildSystemNICs 列出本机启用中的网卡地址,供主控在配置 xray 出站 sendThrough
	// (多 IP 机器指定从哪个源 IP 出站)时给用户选。旧版 agent 无此路由,主控据此降级为手填。
	PathChildSystemNICs = "/api/child/system/nics"
	// PathChildLogs 让主控拉取本机日志:service=agent 读 agent 自身的日志文件(lumberjack),
	// service=xray/nginx 走 journalctl。旧版 agent 无此路由,主控据此降级提示"版本过低"。
	PathChildLogs = "/api/child/logs"
	// PathChildLogFiles 列出/删除 agent 日志目录下的日志文件(GET 列表、DELETE 删除或清空)。
	// 旧版 agent 无此路由 → 404,主控据此提示"需升级 agent"。
	PathChildLogFiles   = "/api/child/logs/files"
	PathChildInbounds   = "/api/child/inbounds"
	PathChildOutbounds  = "/api/child/outbounds"
	PathChildRouting    = "/api/child/routing"
	PathChildPortsCheck = "/api/child/ports/check"
	PathChildScan       = "/api/child/scan"
	PathChildCertDeploy = "/api/child/cert/deploy"
	PathChildNginxSetup = "/api/child/nginx/setup-ssl"
	// PathChildNginxServersList 列出 setup-ssl 实际写入的 servers/ 目录里所有 *.conf,
	// 用于前端在 wss 提交前检测目标域名是否已被(reality / 旧 wss)占用。
	PathChildNginxServersList = "/api/child/nginx/servers-list"
	PathChildDomainProbe      = "/api/child/domains/latency"
	PathChildNginxClearStream = "/api/child/nginx/clear-stream-port"
	PathChildValidateSite     = "/api/child/validate-site"
	PathChildLimiter          = "/api/child/limiter"
	PathChildSwitchXrayMode   = "/api/child/agent/switch-xray-mode"
	PathChildSwitchNginxMode  = "/api/child/agent/switch-nginx-mode"
	PathChildSwitchListenPort = "/api/child/agent/switch-listen-port"
	PathChildUpdateMasterURL  = "/api/child/agent/update-master-url"
	PathChildAgentUninstallV2 = "/api/child/agent/uninstall-v2"
	PathChildTakeoverXray     = "/api/child/external-xray/takeover"
	// PathChildXUIDetect 只读检测本机是否存在 3x-ui 实例及其运行状态与端口，绝不修改或停止任何进程
	PathChildXUIDetect        = "/api/child/xui/detect"
	// PathChildBatchApply 一次性提交多个 inbound add-client + routing rule add_user 改动,
	// 在 inboundsMu 锁内单次读 config + 单次写盘 + per-inbound runtime apply 完成。
	// 用于套餐绑用户场景:同台 server 上多个 routed 节点的所有改动合并成 1 次 round-trip。
	PathChildBatchApply = "/api/child/batch-apply"

	// WARP 出站管理 — 每个 agent 各自注册 Cloudflare WARP 账号,本机 xray 双 outbound(warp-v4/warp-v6)
	PathChildWarpInstall = "/api/child/warp/install"
	PathChildWarpStatus  = "/api/child/warp/status"
	PathChildWarpLicense = "/api/child/warp/license"
	PathChildWarpRemove  = "/api/child/warp/remove"

	PathChildLineSpeedStatus  = "/api/child/line-speedtest/status"
	PathChildLineSpeedInstall = "/api/child/line-speedtest/install"
	PathChildLineSpeedRemove  = "/api/child/line-speedtest/remove"
	PathChildLineSpeedRun     = "/api/child/line-speedtest/run"

	PathChildWebSSHFiles     = "/api/child/webssh/files"
	PathChildWebSSHFileChunk = "/api/child/webssh/files/chunk"
	PathChildExpiryGuardProxy = "/api/child/expiry-guard/proxy"
)

const (
	CapabilityAgentUninstallV2       = "agent_uninstall_v2"
	CapabilityAgentSelfUpgrade       = "agent_self_upgrade"
	CapabilityXrayVersionSelectV1    = "xray_version_select_v1"
	CapabilityXrayAuthorizationV2    = "xray_authorization_v2"
	CapabilityWireGuardPeerUsersV1   = "wireguard_peer_users_v1"
	CapabilityLimiterDeniedV1        = "limiter_denied_v1"
	CapabilityForwardingSpeedLimitV1 = "forwarding_speed_limit_v1"
	CapabilityWebSSHFilesV1          = "webssh_files_v1"
	CapabilityExpiryGuardProxyV1     = "expiry_guard_proxy_v1"
)

const (
	PathChildXrayInstallStream    = "/api/child/xray/install-stream"
	PathChildXrayRemoveStream     = "/api/child/xray/remove-stream"
	PathChildNginxInstallSSE      = "/api/child/nginx/install-stream"
	PathChildNginxRemoveSSE       = "/api/child/nginx/remove-stream"
	PathChildAgentUpgradeStream   = "/api/child/agent/upgrade-stream"
	PathChildAgentUninstallStream = "/api/child/agent/uninstall-stream"
)

const (
	PathRemoteWebSocket = "/api/remote/ws"
	PathRemoteHeartbeat = "/api/remote/heartbeat"
	PathRemoteTraffic   = "/api/remote/traffic"
	PathRemoteSpeed     = "/api/remote/speed"
)

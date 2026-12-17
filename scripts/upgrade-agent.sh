#!/usr/bin/env bash
# 手动升级 relaydock-agent 到 GitHub release(默认 latest,可指定版本如 v0.1.4)。
#
# 适用场景:UI "升级"按钮卡住、agent 进程没换、需要绕过卡死 handler 强制刷新。
#
# 用法:
#   bash upgrade-agent.sh              # 升级到 GitHub latest
#   bash upgrade-agent.sh v0.1.4       # 升级到指定 tag
#
# 兼容:
#   - systemd (Debian/Ubuntu/CentOS 等) — systemctl restart relaydock-agent
#   - OpenRC (Alpine LXC 等)            — rc-service relaydock-agent restart
#   - 都不在则用 supervise-daemon / 裸 nohup 启动(打印提示由用户接管)
#
# 失败兜底:
#   - 下载失败 → 退出,不动现有 binary
#   - 替换前自动备份到 /usr/local/bin/relaydock-agent.bak-<timestamp>,启动失败可手动回滚
#
set -euo pipefail

REPO="violetaini/relaydock-agent"
BIN="${RELAYDOCK_AGENT_BIN:-}"
if [ -z "$BIN" ]; then
    if command -v relaydock-agent >/dev/null 2>&1; then BIN="$(command -v relaydock-agent)"
    elif [ -x /opt/relaydock-agent/bin/relaydock-agent ]; then BIN=/opt/relaydock-agent/bin/relaydock-agent
    else BIN=/usr/local/bin/relaydock-agent; fi
fi
TARGET="${1:-latest}"

err() { echo "[ERROR] $*" >&2; exit 1; }
log() { echo "[$(date +%H:%M:%S)] $*"; }

# 必须 root(写 /usr/local/bin + 控制服务)
[ "$(id -u)" = 0 ] || err "请用 root 运行"

# 只接受稳定 X.Y.Z 版本。无法确认当前或目标版本时必须拒绝，避免把可用
# agent 替换成较旧版本。
is_stable_version() {
    local candidate="${1#v}"
    case "$candidate" in
        ""|*[^0-9.]*|.*|*.|*..*) return 1 ;;
    esac
    local part1 part2 part3 extra
    IFS='.' read -r part1 part2 part3 extra <<< "$candidate"
    [ -n "$part1" ] && [ -n "$part2" ] && [ -n "$part3" ] && [ -z "${extra:-}" ]
}

# 输出 -1/0/1，分别表示第一个版本小于/等于/大于第二个版本。
compare_stable_versions() {
    local left1 left2 left3 left_extra right1 right2 right3 right_extra
    IFS='.' read -r left1 left2 left3 left_extra <<< "${1#v}"
    IFS='.' read -r right1 right2 right3 right_extra <<< "${2#v}"
    if (( 10#$left1 < 10#$right1 )); then echo -1; return; fi
    if (( 10#$left1 > 10#$right1 )); then echo 1; return; fi
    if (( 10#$left2 < 10#$right2 )); then echo -1; return; fi
    if (( 10#$left2 > 10#$right2 )); then echo 1; return; fi
    if (( 10#$left3 < 10#$right3 )); then echo -1; return; fi
    if (( 10#$left3 > 10#$right3 )); then echo 1; return; fi
    echo 0
}

# 1. 探测架构
ARCH=$(uname -m)
case $ARCH in
    x86_64)        ARCH_NAME="amd64" ;;
    aarch64|arm64) ARCH_NAME="arm64" ;;
    *) err "不支持的架构: $ARCH" ;;
esac
log "架构: $ARCH_NAME"

# 2. 读取当前版本。新版 agent 提供隐藏 __version 子命令；旧版本无法确认时
# fail closed，避免手动脚本成为绕过面板升级保护的入口。
CURRENT_VERSION="$($BIN __version 2>/dev/null || true)"
CURRENT_VERSION="${CURRENT_VERSION#v}"
is_stable_version "$CURRENT_VERSION" || err "无法读取当前 Agent 的稳定版本；为防止降级，拒绝自动替换"
log "当前版本: v$CURRENT_VERSION"

TMP="$(mktemp /tmp/relaydock-agent-new.XXXXXX)"
RELEASE_JSON="$(mktemp /tmp/relaydock-agent-release.XXXXXX)"
trap 'rm -f "$TMP" "$TMP.sig" "$RELEASE_JSON"' EXIT

# 3. 解析目标版本 path(URL 前缀由镜像链各自接上)。latest 先解析为固定 tag，
# 这样下载时不会因 GitHub latest 指向变化而绕过版本比较。
PROXY_BASES=()
proxy="${RELAYDOCK_GITHUB_PROXY:-}"
if [[ -n "$proxy" ]]; then
    [[ "$proxy" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9._~%/-]*)?$ ]] || err "GitHub 代理必须是 HTTPS 地址"
    PROXY_BASES+=("${proxy%/}/")
fi
PROXY_BASES+=("")
for base in https://ghfast.top/ https://gh-proxy.org/; do
    [[ "$base" == "${proxy%/}/" ]] || PROXY_BASES+=("$base")
done
fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 8 --max-time "$3" --speed-time 15 --speed-limit 1024 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        timeout "$3" wget -q --tries=1 --connect-timeout=8 --read-timeout=15 -O "$2" "$1"
    else
        err "没有 curl/wget,无法下载"
    fi
}
if [ "$TARGET" = "latest" ]; then
    TAG=""
    for base in "${PROXY_BASES[@]}"; do
        fetch "${base}https://api.github.com/repos/${REPO}/releases/latest" "$RELEASE_JSON" 12 || continue
        TAG="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$RELEASE_JSON" | head -n 1)"
        if is_stable_version "${TAG#v}"; then break; fi
        TAG=""
    done
    [ -n "$TAG" ] || err "无法解析 GitHub 最新 release tag"
    log "目标: GitHub latest ($TAG)"
else
    # 允许带或不带 v 前缀
    case "$TARGET" in v*) TAG="$TARGET" ;; *) TAG="v$TARGET" ;; esac
    log "目标: $TAG"
fi

TARGET_VERSION="${TAG#v}"
is_stable_version "$TARGET_VERSION" || err "目标版本不是稳定 X.Y.Z release: $TAG"
comparison="$(compare_stable_versions "$TARGET_VERSION" "$CURRENT_VERSION")"
if (( comparison <= 0 )); then
    err "拒绝降级: 目标 v$TARGET_VERSION 不高于当前 v$CURRENT_VERSION"
fi
PATH_SUFFIX="releases/download/v${TARGET_VERSION}/relaydock-agent-linux-${ARCH_NAME}"

# 4. 对每个来源成对下载并验签，失败时不复用旧签名。
SIG="$TMP.sig"
verified=0
command -v timeout >/dev/null 2>&1 || err "系统缺少 timeout，拒绝升级"
for base in "${PROXY_BASES[@]}"; do
    URL="${base}https://github.com/${REPO}/${PATH_SUFFIX}"
    log "下载 ${base:-GitHub} $TAG ..."
    budget=90
    if [[ -z "$base" ]]; then budget=40; fi
    if fetch "$URL" "$TMP" "$budget" && fetch "${URL}.sig" "$SIG" 12 &&
       timeout 15 "$BIN" __verify-update "$TMP" "$SIG"; then
        verified=1
        break
    fi
    log "下载或验签失败，尝试下一个来源"
done
[ "$verified" = 1 ] || err "所有来源均未能提供可验签的升级文件，拒绝升级"
SIZE=$(du -h "$TMP" | cut -f1)
NEW_MD5=$(md5sum "$TMP" | awk '{print $1}')
log "下载完成，签名校验通过，大小 $SIZE"

# 5. 与现有 binary 对比;一样就不动
if [ -f "$BIN" ]; then
    OLD_MD5=$(md5sum "$BIN" | awk '{print $1}')
    if [ "$OLD_MD5" = "$NEW_MD5" ]; then
        log "现有 binary 已是该版本 (md5=$NEW_MD5),无需替换"
        exit 0
    fi
    BAK="${BIN}.bak-$(date +%s)"
    cp "$BIN" "$BAK"
    log "已备份: $BAK (md5=$OLD_MD5)"
fi

# 6. 原子替换(避免 "text file busy" — 旧进程占着 inode 不能直接 cp 覆盖)
chmod +x "$TMP"
STAGED="$(mktemp "$(dirname "$BIN")/.relaydock-agent.new.XXXXXXXX")"
cp "$TMP" "$STAGED"
chmod 0755 "$STAGED"
mv -f -- "$STAGED" "$BIN"
rm -f "$TMP"
rm -f "$SIG" "$RELEASE_JSON"
trap - EXIT
log "已替换 $BIN"

# 7. 重启服务 — 顺序探测,谁活跃用谁
restarted=0
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 \
   && systemctl list-unit-files relaydock-agent.service >/dev/null 2>&1; then
    log "systemd 模式: systemctl restart relaydock-agent"
    systemctl restart relaydock-agent
    restarted=1
elif command -v rc-service >/dev/null 2>&1 \
     && rc-service --exists relaydock-agent 2>/dev/null; then
    log "OpenRC 模式: rc-service relaydock-agent restart"
    rc-service relaydock-agent restart
    restarted=1
elif pgrep -f "/usr/local/bin/relaydock-agent" >/dev/null 2>&1; then
    # 裸 nohup 模式 — kill 老进程,新 binary 需要用户原命令再启
    log "[WARN] 检测到非 systemd/OpenRC 模式 relaydock-agent 进程,本脚本不自动重启"
    log "[WARN] 请你手动:pkill -f /usr/local/bin/relaydock-agent && nohup /usr/local/bin/relaydock-agent -c <config> &"
else
    log "[WARN] 未检测到 relaydock-agent 进程或服务,二进制已替换但需要手动启动"
fi

# 8. 验证
sleep 3
if [ $restarted -eq 1 ]; then
    if pgrep -f "/usr/local/bin/relaydock-agent" >/dev/null 2>&1; then
        log "✅ 升级完成,agent 正在运行"
    else
        log "[ERROR] agent 进程未起来,查看 journalctl -u relaydock-agent / /var/log/relaydock-agent/relaydock-agent.log 排查"
        log "[ERROR] 回滚命令: mv $BAK $BIN && systemctl restart relaydock-agent  # 或 rc-service relaydock-agent restart"
        exit 1
    fi
fi

log "done"

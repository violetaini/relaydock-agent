package limiter

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/time/rate"
)

// ipEntry 单个 IP 的元数据,带 lastSeen 用于 LRU 踢最旧。
type ipEntry struct {
	uid      int
	lastSeen time.Time
}

// emailIPMap 是 per-user 的 IP 表 + mutex。
// 设计:
//   - 用 map[ip]*ipEntry 替代之前的 sync.Map,需要遍历找 lastSeen 最旧的项,sync.Map 不擅长
//   - 内部加一把 mutex 串行化 read-modify-write(检查超限 → 踢最旧 → 加新),避免并发覆盖
type emailIPMap struct {
	mu sync.Mutex
	m  map[string]*ipEntry
}

func newEmailIPMap() *emailIPMap {
	return &emailIPMap{m: make(map[string]*ipEntry)}
}

type InboundInfo struct {
	Tag                       string
	NodeSpeedLimit            uint64            // Bytes/s, 0 = unlimited
	InboundSharedLimit        bool              // anonymous traffic shares one tag-scoped bucket when enabled
	InboundSharedBucket       *rate.Limiter     // stable across syncs so existing forwarding links update immediately
	UserInfo                  *sync.Map         // key: "tag|email|uid" -> UserInfo (GetUserBucket 用 "tag|email|" 前缀匹配)
	BucketHub                 *sync.Map         // key: email -> *rate.Limiter (与 GetUserBucket/SetUserSpeed 一致)
	UserOnlineIP              *sync.Map         // key: email -> *emailIPMap (内层 ip -> *ipEntry + mu)
	WireGuardUsers            map[string]string // canonical tunnel source IP -> email; immutable after InboundInfo.Store
	WireGuardIdentityRequired bool              // sticky until DeleteInboundLimiter; stale snapshots must fail closed
}

// KickCounter 累计每个 email 触发「连接数上限被拒绝」的次数(上报给主控算 delta → tg 通知)。
// 采用 sync.Map[email]*int64,累计语义(从 agent 启动开始单调递增);主控算 delta = current - prev_seen。
// (原为设备数「踢最旧」计数,现语义改为连接数超限拒绝次数。)
var KickCounter sync.Map // map[string]*int64

// connCount 每个 group 的**当前并发连接数**(group = "<user>|<物理父节点ID>",由主控下发)。
// 一个用户在同一物理节点(含其路由出站子账户)的所有 email 共享同一 group → 共享一份连接配额。
// AcquireConn 进连接 +1、ReleaseConn 出连接 -1;精确并发(靠 dispatcher 的 ctx AfterFunc 释放)。
var connCount sync.Map // map[string]*atomic.Int64

func connCounter(group string) *atomic.Int64 {
	if v, ok := connCount.Load(group); ok {
		return v.(*atomic.Int64)
	}
	v, _ := connCount.LoadOrStore(group, new(atomic.Int64))
	return v.(*atomic.Int64)
}

// lookupUserInfo 按 (tag,email) 前缀扫描找到该用户的限流配置。
func (l *Limiter) lookupUserInfo(tag, email string) (UserInfo, bool) {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		return UserInfo{}, false
	}
	info := value.(*InboundInfo)
	var found UserInfo
	var hit bool
	expectedPrefix := fmt.Sprintf("%s|%s|", tag, email)
	info.UserInfo.Range(func(k, v interface{}) bool {
		key := k.(string)
		if len(key) >= len(expectedPrefix) && key[:len(expectedPrefix)] == expectedPrefix {
			found = v.(UserInfo)
			hit = true
			return false
		}
		return true
	})
	return found, hit
}

func canonicalWireGuardHostIP(address string) (string, bool) {
	if prefix, err := netip.ParsePrefix(address); err == nil {
		return prefix.Addr().Unmap().String(), true
	}
	if addr, err := netip.ParseAddr(address); err == nil {
		return addr.Unmap().String(), true
	}
	return "", false
}

func buildWireGuardUsers(peers []WireGuardPeerUser) map[string]string {
	if len(peers) == 0 {
		return nil
	}
	out := make(map[string]string, len(peers))
	for _, p := range peers {
		email := p.Email
		if email == "" {
			continue
		}
		if ip, ok := canonicalWireGuardHostIP(p.Address); ok && ip != "" {
			out[ip] = email
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ResolveWireGuardPeerUser resolves Xray WireGuard's source tunnel IP back to a
// per-user email. Xray does not populate Inbound.User for WireGuard, so the
// dispatcher uses this mapping to synthesize a MemoryUser and reuse the normal
// limiter/stat wrappers.
func (l *Limiter) ResolveWireGuardPeerUser(tag, sourceIP string) (email string, ok bool) {
	value, exists := l.InboundInfo.Load(tag)
	if !exists {
		return "", false
	}
	info := value.(*InboundInfo)
	if len(info.WireGuardUsers) == 0 {
		return "", false
	}
	ip, valid := canonicalWireGuardHostIP(sourceIP)
	if !valid {
		return "", false
	}
	email, ok = info.WireGuardUsers[ip]
	return email, ok
}

// HasWireGuardPeerMappings reports whether an inbound has opted into the
// WireGuard source-to-user identity contract. When true, callers must reject
// sources that ResolveWireGuardPeerUser cannot resolve instead of treating
// them as anonymous traffic.
func (l *Limiter) HasWireGuardPeerMappings(tag string) bool {
	value, exists := l.InboundInfo.Load(tag)
	if !exists {
		return false
	}
	return value.(*InboundInfo).WireGuardIdentityRequired
}

// AcquireConn 在新连接建立时调用:按 group 累计并发连接数并做「满额拒绝」判定。
//   - 返回 ok=false → 已达连接上限,dispatcher 应断流(不建出站);同时累计 KickCounter 供主控通知。
//   - 返回 ok=true  → 放行;调用方必须在连接结束时 ReleaseConn(group) 以精确 -1。
//
// connLimit<=0(不限)时仍计数(供用户视图展示当前连接数),但永不拒绝。
// group 为空(老主控未下发 ConnGroup)时退化按 email 计数,行为仍正确(只是不跨 email 共享)。
func (l *Limiter) AcquireConn(tag, email string) (ok bool, group string) {
	u, found := l.lookupUserInfo(tag, email)
	if !found {
		// Still track concurrent connections for authorized non-empty Xray emails even before
		// limiter_config arrives or when no per-user limit policy is pushed.
		if email == "" {
			return true, ""
		}
		if strings.Contains(email, "|") {
			group = "email|" + email
		} else {
			group = email
		}
		connCounter(group).Add(1)
		return true, group
	}
	if u.Denied {
		incrementKickCounter(email)
		return false, ""
	}
	group = u.ConnGroup
	if group == "" {
		group = email
	}
	connLimit := u.DeviceLimit // 现语义 = 并发连接上限
	c := connCounter(group)
	n := c.Add(1)
	if connLimit > 0 && n > int64(connLimit) {
		c.Add(-1) // 撤销本次占用
		incrementKickCounter(email)
		return false, ""
	}
	return true, group
}

// ReleaseConn 在连接结束时调用,把 group 的并发连接数 -1(下限 0)。
func (l *Limiter) ReleaseConn(group string) {
	if group == "" {
		return
	}
	c := connCounter(group)
	if c.Add(-1) < 0 {
		c.Store(0)
	}
}

// ConnCountSnapshot 返回各 group 当前并发连接数(>0 的项),供上报主控/用户视图展示。
func (l *Limiter) ConnCountSnapshot() map[string]int64 {
	out := make(map[string]int64)
	connCount.Range(func(k, v interface{}) bool {
		if n := v.(*atomic.Int64).Load(); n > 0 {
			out[k.(string)] = n
		}
		return true
	})
	return out
}

type Limiter struct {
	InboundInfo *sync.Map // key: tag -> *InboundInfo
	// autoLimited 记录当前正被自动限速(SetUserSpeed 临时覆盖)的 "tag|email" -> uint64(bytes/s)。
	// GetOnlineUsers 的空闲 bucket 清理、UpdateInboundLimiter/SyncInboundLimiter 与 GetUserBucket 都必须尊重它,
	// 否则会把 auto 限速正在用的 bucket 删掉或重置成无限,导致不同连接/不同端口出现绕过。
	autoLimited sync.Map // key: "tag|email" -> uint64
	autoRules   sync.Map // key: tag -> bool
	bucketRefs  sync.Map // key: *rate.Limiter -> *atomic.Int64 (active open link refs)
}

func (l *Limiter) AcquireBucketRef(bucket *rate.Limiter) {
	if l == nil || bucket == nil {
		return
	}
	if v, ok := l.bucketRefs.Load(bucket); ok {
		v.(*atomic.Int64).Add(1)
		return
	}
	counter := new(atomic.Int64)
	actual, _ := l.bucketRefs.LoadOrStore(bucket, counter)
	actual.(*atomic.Int64).Add(1)
}

func (l *Limiter) ReleaseBucketRef(bucket *rate.Limiter) {
	if l == nil || bucket == nil {
		return
	}
	v, ok := l.bucketRefs.Load(bucket)
	if !ok {
		return
	}
	counter := v.(*atomic.Int64)
	if counter.Add(-1) <= 0 {
		counter.Store(0)
	}
}

func (l *Limiter) bucketRefCount(bucket *rate.Limiter) int64 {
	if l == nil || bucket == nil {
		return 0
	}
	if v, ok := l.bucketRefs.Load(bucket); ok {
		return v.(*atomic.Int64).Load()
	}
	return 0
}

func autoLimitKey(tag, email string) string {
	return tag + "|" + email
}

func (l *Limiter) getAutoLimit(tag, email string) uint64 {
	if v, ok := l.autoLimited.Load(autoLimitKey(tag, email)); ok {
		if rateBytes, ok := v.(uint64); ok && rateBytes > 0 {
			return rateBytes
		}
	}
	return 0
}

// SetAutoSpeedRulesEnabled records whether an inbound tag has active auto speed rules.
func (l *Limiter) SetAutoSpeedRulesEnabled(tag string, enabled bool) {
	if enabled {
		l.autoRules.Store(tag, true)
		return
	}
	l.autoRules.Delete(tag)
}

// HasAutoSpeedRules reports whether an inbound tag has active auto speed rules.
func (l *Limiter) HasAutoSpeedRules(tag string) bool {
	if v, ok := l.autoRules.Load(tag); ok {
		enabled, _ := v.(bool)
		return enabled
	}
	return false
}

// ShouldDisableSplice reports whether kernel splice copy must be disabled on this link
// so RateReader/RateWriter can enforce current or dynamic (AutoSpeed) limits.
func (l *Limiter) ShouldDisableSplice(tag string, bucket *rate.Limiter) bool {
	if bucket != nil {
		lim := bucket.Limit()
		if lim < rate.Limit(math.MaxFloat64) && lim != rate.Inf {
			return true
		}
	}
	return l.HasAutoSpeedRules(tag)
}

// HasUserInInbound reports whether email is registered (in UserInfo or BucketHub) on tag.
func (l *Limiter) HasUserInInbound(tag, email string) bool {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		return false
	}
	info := value.(*InboundInfo)
	if _, exists := info.BucketHub.Load(email); exists {
		return true
	}
	found := false
	expectedPrefix := fmt.Sprintf("%s|%s|", tag, email)
	info.UserInfo.Range(func(k, _ interface{}) bool {
		key := k.(string)
		if len(key) >= len(expectedPrefix) && key[:len(expectedPrefix)] == expectedPrefix {
			found = true
			return false
		}
		return true
	})
	return found
}

// TagsForEmail returns all inbound tags that contain email (sorted).
func (l *Limiter) TagsForEmail(email string) []string {
	var tags []string
	l.InboundInfo.Range(func(key, _ interface{}) bool {
		tag := key.(string)
		if l.HasUserInInbound(tag, email) {
			tags = append(tags, tag)
		}
		return true
	})
	return tags
}

func New() *Limiter {
	return &Limiter{
		InboundInfo: new(sync.Map),
	}
}

func (l *Limiter) AddInboundLimiter(tag string, nodeSpeedLimit uint64, users []UserInfo, wgPeers ...WireGuardPeerUser) {
	l.AddInboundLimiterWithSharedLimit(tag, nodeSpeedLimit, false, users, wgPeers...)
}

// AddInboundLimiterWithSharedLimit enables a single tag-scoped rate bucket for
// anonymous traffic. It is intended for dokodemo-door forwarding inbounds;
// authenticated and WireGuard traffic continues to use per-user buckets.
func (l *Limiter) AddInboundLimiterWithSharedLimit(tag string, nodeSpeedLimit uint64, inboundSharedLimit bool, users []UserInfo, wgPeers ...WireGuardPeerUser) {
	wgUsers := buildWireGuardUsers(wgPeers)
	sharedBucket := rate.NewLimiter(rate.Limit(math.MaxFloat64), math.MaxInt)
	setLimiterRate(sharedBucket, sharedLimitRate(nodeSpeedLimit, inboundSharedLimit))
	info := &InboundInfo{
		Tag:                       tag,
		NodeSpeedLimit:            nodeSpeedLimit,
		InboundSharedLimit:        inboundSharedLimit,
		InboundSharedBucket:       sharedBucket,
		UserInfo:                  new(sync.Map),
		BucketHub:                 new(sync.Map),
		UserOnlineIP:              new(sync.Map),
		WireGuardUsers:            wgUsers,
		WireGuardIdentityRequired: len(wgUsers) > 0,
	}
	for _, u := range users {
		key := fmt.Sprintf("%s|%s|%d", tag, u.Email, u.UID)
		info.UserInfo.Store(key, u)
	}
	l.InboundInfo.Store(tag, info)
}

// SyncInboundLimiter 用主控下发的最新配置整体刷新一个 inbound 的限速。
//
// 与 AddInboundLimiter 的关键区别:**沿用原有的 BucketHub 和 UserOnlineIP**。
//
// 为什么必须沿用:dispatcher 只在连接建立时调一次 GetUserBucket,把拿到的
// *rate.Limiter 包进 RateWriter 伴随该连接终生(见 dispatcher/default.go)。
// 换掉 BucketHub 之后,存量连接手里仍是旧桶对象 —— 改了限速对已经连上的人
// 完全不生效,只有新建连接才拿到新值。线上表现就是"配置后过一阵才生效、
// 客户端重连一下就生效了"。
//
// UserOnlineIP 同理:重建会把在线设备统计清零,而限速下发在每次 WS 重连时
// 都会发生,等于设备数统计被反复清空。
func (l *Limiter) SyncInboundLimiter(tag string, nodeSpeedLimit uint64, users []UserInfo, wgPeers ...WireGuardPeerUser) {
	l.SyncInboundLimiterWithSharedLimit(tag, nodeSpeedLimit, false, users, wgPeers...)
}

// SyncInboundLimiterWithSharedLimit refreshes both user policies and the
// optional anonymous inbound-wide bucket while preserving live bucket objects.
func (l *Limiter) SyncInboundLimiterWithSharedLimit(tag string, nodeSpeedLimit uint64, inboundSharedLimit bool, users []UserInfo, wgPeers ...WireGuardPeerUser) {
	old, ok := l.InboundInfo.Load(tag)
	if !ok {
		l.AddInboundLimiterWithSharedLimit(tag, nodeSpeedLimit, inboundSharedLimit, users, wgPeers...)
		return
	}
	prev := old.(*InboundInfo)
	wgUsers := buildWireGuardUsers(wgPeers)
	sharedBucket := prev.InboundSharedBucket
	if sharedBucket == nil {
		sharedBucket = rate.NewLimiter(rate.Limit(math.MaxFloat64), math.MaxInt)
	}
	setLimiterRate(sharedBucket, sharedLimitRate(nodeSpeedLimit, inboundSharedLimit))

	// 仍然整体换 InboundInfo 而不是原地改 NodeSpeedLimit:后者会与 GetUserBucket
	// 的无锁读构成数据竞争。换指针由 sync.Map.Store 保证可见性。
	info := &InboundInfo{
		Tag:                       tag,
		NodeSpeedLimit:            nodeSpeedLimit,
		InboundSharedLimit:        inboundSharedLimit,
		InboundSharedBucket:       sharedBucket,
		UserInfo:                  new(sync.Map),
		BucketHub:                 prev.BucketHub,
		UserOnlineIP:              prev.UserOnlineIP,
		WireGuardUsers:            wgUsers,
		WireGuardIdentityRequired: prev.WireGuardIdentityRequired || len(wgUsers) > 0,
	}
	for _, u := range users {
		info.UserInfo.Store(fmt.Sprintf("%s|%s|%d", tag, u.Email, u.UID), u)
	}
	l.InboundInfo.Store(tag, info)

	// 把新速率写进存量桶,存量连接立刻感知。
	// 若用户正被 auto 限速覆盖,取 static 與 auto 的較小值(minPositive),避免同步刷新覆蓋自動限速。
	for _, u := range users {
		if u.Denied {
			l.autoLimited.Delete(autoLimitKey(tag, u.Email))
		}
		if bucket, ok := info.BucketHub.Load(u.Email); ok {
			b := bucket.(*rate.Limiter)
			if u.Denied {
				// A zero-rate, zero-burst bucket makes existing wrappers fail their
				// next wait instead of retaining the previous burst allowance.
				b.SetLimit(0)
				b.SetBurst(0)
				continue
			}
			limit := determineRate(determineRate(nodeSpeedLimit, u.SpeedLimit), l.getAutoLimit(tag, u.Email))
			setLimiterRate(b, limit)
		}
	}
}

func sharedLimitRate(nodeSpeedLimit uint64, enabled bool) uint64 {
	if !enabled {
		return 0
	}
	return nodeSpeedLimit
}

func setLimiterRate(bucket *rate.Limiter, bytesPerSecond uint64) {
	if bytesPerSecond == 0 {
		bucket.SetLimit(rate.Limit(math.MaxFloat64))
		bucket.SetBurst(math.MaxInt)
		return
	}
	bucket.SetLimit(rate.Limit(bytesPerSecond))
	bucket.SetBurst(calcBurst(bytesPerSecond))
}

// GetInboundSharedBucket returns the tag-scoped aggregate bucket for anonymous
// traffic. A false result means the inbound did not explicitly opt in or its
// current limit is unlimited.
func (l *Limiter) GetInboundSharedBucket(tag string) (*rate.Limiter, bool) {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		return nil, false
	}
	info := value.(*InboundInfo)
	if !info.InboundSharedLimit || info.NodeSpeedLimit == 0 || info.InboundSharedBucket == nil {
		return nil, false
	}
	return info.InboundSharedBucket, true
}

func (l *Limiter) UpdateInboundLimiter(tag string, users []UserInfo) {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		l.AddInboundLimiter(tag, 0, users)
		return
	}
	info := value.(*InboundInfo)
	for _, u := range users {
		key := fmt.Sprintf("%s|%s|%d", tag, u.Email, u.UID)
		info.UserInfo.Store(key, u)
		if u.Denied {
			l.autoLimited.Delete(autoLimitKey(tag, u.Email))
			if bucket, ok := info.BucketHub.Load(u.Email); ok {
				b := bucket.(*rate.Limiter)
				b.SetLimit(0)
				b.SetBurst(0)
			}
			continue
		}
		limit := determineRate(determineRate(info.NodeSpeedLimit, u.SpeedLimit), l.getAutoLimit(tag, u.Email))
		// BucketHub 以 email 为 key(与 GetUserBucket 存的一致),不能用组合 key,否则 Load 永远 miss。
		// 若静态和 auto 均已解除(limit==0),也必须在原 bucket 上恢复无限,否则存量连接会永远被旧速度卡死。
		if bucket, ok := info.BucketHub.Load(u.Email); ok {
			setLimiterRate(bucket.(*rate.Limiter), limit)
		}
	}
}

func (l *Limiter) DeleteInboundLimiter(tag string) {
	l.InboundInfo.Delete(tag)
}

func (l *Limiter) GetUserBucket(tag string, email string, ip string) (limiter *rate.Limiter, hasLimit bool, reject bool) {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		return nil, false, false
	}

	info := value.(*InboundInfo)
	nodeLimit := info.NodeSpeedLimit

	var userLimit uint64
	var uid int
	var denied bool

	// Find user info by scanning keys with matching tag and email prefix
	info.UserInfo.Range(func(k, v interface{}) bool {
		key := k.(string)
		u := v.(UserInfo)
		expectedPrefix := fmt.Sprintf("%s|%s|", tag, email)
		if len(key) >= len(expectedPrefix) && key[:len(expectedPrefix)] == expectedPrefix {
			uid = u.UID
			userLimit = u.SpeedLimit
			if u.Denied {
				denied = true
			}
			return false
		}
		return true
	})

	if denied {
		return nil, false, true
	}

	// 连接数限制已迁到 AcquireConn(按 group 精确并发计数、满额拒绝),与此处解耦。
	// 这里只记录 IP 给在线用户上报用(GetOnlineUsers 每周期重置)。reject 恒为 false。
	now := time.Now()
	ipMap := newEmailIPMap()
	actual, _ := info.UserOnlineIP.LoadOrStore(email, ipMap)
	em := actual.(*emailIPMap)
	em.mu.Lock()
	em.m[ip] = &ipEntry{uid: uid, lastSeen: now}
	em.mu.Unlock()

	// Speed limit
	limit := determineRate(determineRate(nodeLimit, userLimit), l.getAutoLimit(tag, email))
	if limit > 0 {
		newLimiter := rate.NewLimiter(rate.Limit(limit), calcBurst(limit))
		if v, loaded := info.BucketHub.LoadOrStore(email, newLimiter); loaded {
			return v.(*rate.Limiter), true, false
		}
		return newLimiter, true, false
	}

	// No static or auto limit — create an unlimited bucket so auto speed limit or live sync
	// can dynamically throttle existing connections in place.
	unlimited := rate.NewLimiter(rate.Limit(math.MaxFloat64), math.MaxInt)
	if v, loaded := info.BucketHub.LoadOrStore(email, unlimited); loaded {
		return v.(*rate.Limiter), true, false
	}
	return unlimited, true, false
}

func (l *Limiter) RateWriter(writer buf.Writer, limiter *rate.Limiter) buf.Writer {
	return NewRateWriter(writer, limiter)
}

func (l *Limiter) RateReader(reader buf.Reader, limiter *rate.Limiter) buf.TimeoutReader {
	return NewRateReader(reader, limiter)
}

// GetOnlineUsers returns email -> []ip mapping for the given inbound tag.
// It also resets the online IP tracking for the next collection cycle.
func (l *Limiter) GetOnlineUsers(tag string) map[string][]string {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		return nil
	}
	info := value.(*InboundInfo)
	result := make(map[string][]string)

	// Clean up stale buckets(本周期没有活跃 IP 的 email)。
	// 按 (tag, email) 跳过正被 auto 限速的表项:防止不同端口误保留或清错。
	info.BucketHub.Range(func(key, val interface{}) bool {
		email := key.(string)
		if _, exists := info.UserOnlineIP.Load(email); exists {
			return true
		}
		if bucket, ok := val.(*rate.Limiter); ok && l.bucketRefCount(bucket) > 0 {
			return true
		}
		if l.getAutoLimit(tag, email) > 0 {
			return true
		}
		info.BucketHub.Delete(email)
		if bucket, ok := val.(*rate.Limiter); ok {
			l.bucketRefs.Delete(bucket)
		}
		return true
	})

	info.UserOnlineIP.Range(func(key, value interface{}) bool {
		email := key.(string)
		em := value.(*emailIPMap)
		var ips []string
		em.mu.Lock()
		for ip := range em.m {
			ips = append(ips, ip)
		}
		em.mu.Unlock()
		if len(ips) > 0 {
			result[email] = ips
		}
		info.UserOnlineIP.Delete(email)
		return true
	})

	return result
}

// incrementKickCounter 每被"踢最旧"一次,该 email 累计 +1。Phase 3B 主控收集 delta。
func incrementKickCounter(email string) {
	var counter int64 = 1
	if v, loaded := KickCounter.LoadOrStore(email, &counter); loaded {
		atomic.AddInt64(v.(*int64), 1)
	}
}

// SnapshotKickCounter 返回当前所有 email 的累计被踢次数(给上报用),不清零。
// 主控按 delta = current - last_seen_per_email 算单周期增量。
func SnapshotKickCounter() map[string]int64 {
	out := make(map[string]int64)
	KickCounter.Range(func(k, v interface{}) bool {
		email := k.(string)
		out[email] = atomic.LoadInt64(v.(*int64))
		return true
	})
	return out
}

// SetUserSpeed temporarily overrides a user's speed limit bucket.
// When speedLimit=0, restores the user's original rate (static limit or unlimited).
func (l *Limiter) SetUserSpeed(tag, email string, speedLimit uint64) {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		return
	}
	info := value.(*InboundInfo)
	if user, found := l.lookupUserInfo(tag, email); found && user.Denied {
		if bucket, exists := info.BucketHub.Load(email); exists {
			b := bucket.(*rate.Limiter)
			b.SetLimit(0)
			b.SetBurst(0)
		}
		return
	}
	if speedLimit > 0 {
		// 按 (tag, email) 记录生效中的 auto 限速速率,避免 GetOnlineUsers/UpdateInboundLimiter/SyncInboundLimiter 抹掉它。
		l.autoLimited.Store(autoLimitKey(tag, email), speedLimit)
		effectiveLimit := determineRate(l.getUserStaticLimit(info, tag, email), speedLimit)
		if v, ok := info.BucketHub.Load(email); ok {
			lim := v.(*rate.Limiter)
			setLimiterRate(lim, effectiveLimit)
		} else {
			lim := rate.NewLimiter(rate.Limit(math.MaxFloat64), math.MaxInt)
			setLimiterRate(lim, effectiveLimit)
			info.BucketHub.Store(email, lim)
		}
	} else {
		// 解除该 tag 上该 email 的 auto 限速标记,后续空闲时允许 GetOnlineUsers 清理。
		l.autoLimited.Delete(autoLimitKey(tag, email))
		// Restore to original rate — modify the existing bucket in place
		// so existing connections (holding a reference) are also restored.
		origLimit := l.getUserStaticLimit(info, tag, email)
		if v, ok := info.BucketHub.Load(email); ok {
			setLimiterRate(v.(*rate.Limiter), origLimit)
		}
	}
}

func (l *Limiter) getUserStaticLimit(info *InboundInfo, tag, email string) uint64 {
	var userLimit uint64
	expectedPrefix := fmt.Sprintf("%s|%s|", tag, email)
	info.UserInfo.Range(func(k, v interface{}) bool {
		key := k.(string)
		if len(key) >= len(expectedPrefix) && key[:len(expectedPrefix)] == expectedPrefix {
			u := v.(UserInfo)
			userLimit = u.SpeedLimit
			return false
		}
		return true
	})
	return determineRate(info.NodeSpeedLimit, userLimit)
}

func calcBurst(bytesPerSec uint64) int {
	b := bytesPerSec / 4 // 250ms worth
	if b < 64<<10 {
		return 64 << 10 // min 64KB
	}
	if b > 256<<10 {
		return 256 << 10 // max 256KB
	}
	return int(b)
}

// determineRate returns the minimum non-zero rate between node and user limits.
func determineRate(nodeLimit, userLimit uint64) uint64 {
	if nodeLimit == 0 && userLimit == 0 {
		return 0
	}
	if nodeLimit == 0 {
		return userLimit
	}
	if userLimit == 0 {
		return nodeLimit
	}
	if nodeLimit < userLimit {
		return nodeLimit
	}
	return userLimit
}

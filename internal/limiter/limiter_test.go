package limiter

import (
	"testing"

	"golang.org/x/time/rate"
)

// 验证 B2:UpdateInboundLimiter 改限速后,GetUserBucket 已创建的同一 bucket 的 Limit 被更新。
// 修复前 BucketHub 用组合 key(tag|email|uid)而 GetUserBucket 用 email,导致 Load miss、SetLimit 不执行。
func TestUpdateInboundLimiterUpdatesExistingBucket(t *testing.T) {
	l := New()
	const tag = "ss-test"
	const email = "u@example.com"

	l.AddInboundLimiter(tag, 0, []UserInfo{{UID: 1, Email: email, SpeedLimit: 1 << 20}}) // 1MB/s

	// 连接建立 → 创建 bucket
	bucket, hasLimit, reject := l.GetUserBucket(tag, email, "1.2.3.4")
	if reject || !hasLimit || bucket == nil {
		t.Fatalf("GetUserBucket: reject=%v hasLimit=%v bucket=%v", reject, hasLimit, bucket)
	}
	if int(bucket.Limit()) != 1<<20 {
		t.Fatalf("初始 limit 应为 1MiB/s, got %v", bucket.Limit())
	}

	// 主控下发新限速 2MB/s
	l.UpdateInboundLimiter(tag, []UserInfo{{UID: 1, Email: email, SpeedLimit: 2 << 20}})

	// 同一 bucket(现有连接持有的引用)的 limit 应被就地更新到 2MB/s
	if int(bucket.Limit()) != 2<<20 {
		t.Fatalf("UpdateInboundLimiter 未命中 bucket(key 不一致回归): limit 仍为 %v, 期望 %d", bucket.Limit(), 2<<20)
	}
}

// 限速降到 0(取消静态限速)时,UpdateInboundLimiter 必须【保留同一 bucket 对象并原地置为无限】,
// 而不是删除它。删除会让存量连接(RateWriter 持有旧 bucket 引用)在随后的自动限速 SetUserSpeed 时
// 拿不到同一对象 —— SetUserSpeed 新建的 bucket 对存量连接无效,导致"限速对已有连接不生效"。
// 这是 b3b803a 把 BucketHub key 从组合 key 改成 email key 后,Delete 真正生效引入的回归。
func TestUpdateInboundLimiterZeroKeepsBucketForLiveThrottle(t *testing.T) {
	l := New()
	const tag = "ss-test"
	const email = "u@example.com"

	l.AddInboundLimiter(tag, 0, []UserInfo{{UID: 1, Email: email, SpeedLimit: 1 << 20}})
	// 模拟连接建立,拿到 bucket 引用(dispatcher 的 RateWriter 会一直持有它)
	bucket, _, _ := l.GetUserBucket(tag, email, "1.2.3.4")
	if bucket == nil {
		t.Fatal("前置:bucket 应已创建")
	}

	value, _ := l.InboundInfo.Load(tag)
	info := value.(*InboundInfo)

	// 主控下发 SpeedLimit=0(取消静态限速)
	l.UpdateInboundLimiter(tag, []UserInfo{{UID: 1, Email: email, SpeedLimit: 0}})

	// bucket 仍在 hub,且是同一个对象、被原地置为无限(而非删除/新建)
	v, ok := info.BucketHub.Load(email)
	if !ok {
		t.Fatal("SpeedLimit=0 后 bucket 不应被删除(删了会让 SetUserSpeed 对存量连接失效)")
	}
	if v.(*rate.Limiter) != bucket {
		t.Fatal("应原地复用同一 bucket 对象,而不是新建")
	}

	// 关键:随后自动限速 SetUserSpeed 必须作用到【存量连接持有的同一 bucket】
	l.SetUserSpeed(tag, email, 512<<10) // 512KB/s
	if int(bucket.Limit()) != 512<<10 {
		t.Fatalf("SetUserSpeed 未作用到存量连接的 bucket: limit=%v 期望 %d", bucket.Limit(), 512<<10)
	}
}

func bucketOf(l *Limiter, tag, email string) (*rate.Limiter, bool) {
	v, ok := l.InboundInfo.Load(tag)
	if !ok {
		return nil, false
	}
	b, ok := v.(*InboundInfo).BucketHub.Load(email)
	if !ok {
		return nil, false
	}
	return b.(*rate.Limiter), true
}

// auto 限速(SetUserSpeed)生效后,空闲 bucket 清理(GetOnlineUsers)与静态0的 user sync(UpdateInboundLimiter)
// 都不能删/撤销该 email 的 bucket —— 否则新连接 GetUserBucket 会新建无限 bucket,auto 限速对新连接/重连失效
// (表现为"限速一会儿就没用了")。restore 后标记解除,空闲 bucket 才允许回收。
func TestAutoLimitSurvivesCleanupAndSync(t *testing.T) {
	l := New()
	const tag = "ss-test"
	const email = "u@example.com"
	l.AddInboundLimiter(tag, 0, []UserInfo{{UID: 1, Email: email, SpeedLimit: 0}}) // 无静态限速

	bucket, _, _ := l.GetUserBucket(tag, email, "1.2.3.4") // 建无限 bucket
	l.SetUserSpeed(tag, email, 250000)                     // auto 限速 2Mbps=250000B/s
	if int(bucket.Limit()) != 250000 {
		t.Fatalf("auto 限速未生效: %v", bucket.Limit())
	}

	// 模拟多个上报周期:存量长连接不再调 GetUserBucket → UserOnlineIP 被 drain,email 变"空闲"
	l.GetOnlineUsers(tag)
	l.GetOnlineUsers(tag)
	// 静态0 的 user sync
	l.UpdateInboundLimiter(tag, []UserInfo{{UID: 1, Email: email, SpeedLimit: 0}})

	b, ok := bucketOf(l, tag, email)
	if !ok {
		t.Fatal("auto 限速期间 bucket 被清理(新连接会绕过限速)")
	}
	if b != bucket {
		t.Fatal("bucket 对象被替换,存量连接与新连接脱钩")
	}
	if int(bucket.Limit()) != 250000 {
		t.Fatalf("auto 限速被撤销: limit=%v", bucket.Limit())
	}

	// restore 后,标记解除,空闲 bucket 应被回收
	l.SetUserSpeed(tag, email, 0)
	l.GetOnlineUsers(tag)
	l.GetOnlineUsers(tag)
	if _, ok := bucketOf(l, tag, email); ok {
		t.Fatal("restore 后空闲 bucket 应被清理")
	}
}

func TestInboundSharedBucketIsAggregateAndUpdatesLive(t *testing.T) {
	l := New()
	const tag = "forward-42-hop-0"
	l.AddInboundLimiterWithSharedLimit(tag, 1<<20, true, nil)

	first, enabled := l.GetInboundSharedBucket(tag)
	if !enabled || first == nil {
		t.Fatal("shared inbound limiter was not enabled")
	}
	second, enabled := l.GetInboundSharedBucket(tag)
	if !enabled || second != first {
		t.Fatal("connections on the same inbound must share one bucket")
	}
	if got := uint64(first.Limit()); got != 1<<20 {
		t.Fatalf("initial shared rate=%d want %d", got, 1<<20)
	}

	l.SyncInboundLimiterWithSharedLimit(tag, 2<<20, true, nil)
	updated, enabled := l.GetInboundSharedBucket(tag)
	if !enabled || updated != first {
		t.Fatal("sync replaced the live shared bucket")
	}
	if got := uint64(first.Limit()); got != 2<<20 {
		t.Fatalf("live shared rate=%d want %d", got, 2<<20)
	}

	l.SyncInboundLimiterWithSharedLimit(tag, 0, true, nil)
	if _, enabled := l.GetInboundSharedBucket(tag); enabled {
		t.Fatal("zero node_limit must disable wrapping for new links")
	}
	if first.Limit() != rate.Inf {
		t.Fatalf("existing shared wrappers were not restored to unlimited: %v", first.Limit())
	}
}

func TestInboundSharedBucketDoesNotReplaceAuthenticatedUserBucket(t *testing.T) {
	l := New()
	const tag = "mixed"
	const email = "alice@example.com"
	l.AddInboundLimiterWithSharedLimit(tag, 1<<20, true, []UserInfo{{UID: 1, Email: email, SpeedLimit: 512 << 10}})

	shared, enabled := l.GetInboundSharedBucket(tag)
	if !enabled {
		t.Fatal("shared bucket not enabled")
	}
	user, hasLimit, reject := l.GetUserBucket(tag, email, "192.0.2.1")
	if reject || !hasLimit || user == nil {
		t.Fatalf("user bucket: reject=%v hasLimit=%v bucket=%v", reject, hasLimit, user)
	}
	if user == shared {
		t.Fatal("authenticated traffic must retain its per-user bucket")
	}
	if got := uint64(user.Limit()); got != 512<<10 {
		t.Fatalf("user rate=%d want %d", got, 512<<10)
	}
}

func TestSamePortMultiUserAndConcurrentConnectionsShareExactBucket(t *testing.T) {
	l := New()
	const tag = "port-443"
	l.AddInboundLimiter(tag, 0, []UserInfo{
		{UID: 1, Email: "alice__port-443", SpeedLimit: 250000},
		{UID: 2, Email: "bob__port-443", SpeedLimit: 1250000},
		{UID: 3, Email: "carol__port-443", SpeedLimit: 0},
	})

	aliceConn1, has1, rej1 := l.GetUserBucket(tag, "alice__port-443", "192.0.2.10")
	aliceConn2, has2, rej2 := l.GetUserBucket(tag, "alice__port-443", "192.0.2.11")
	bobConn1, hasBob, rejBob := l.GetUserBucket(tag, "bob__port-443", "192.0.2.12")
	carolConn1, hasCarol, rejCarol := l.GetUserBucket(tag, "carol__port-443", "192.0.2.13")

	if rej1 || rej2 || rejBob || rejCarol || !has1 || !has2 || !hasBob || !hasCarol {
		t.Fatalf("unexpected reject/hasLimit flags")
	}
	if aliceConn1 != aliceConn2 {
		t.Fatal("multiple connections from the same user on the same port must share one bucket")
	}
	if aliceConn1 == bobConn1 || aliceConn1 == carolConn1 || bobConn1 == carolConn1 {
		t.Fatal("different users on the same port must not share buckets")
	}
	if got := int(aliceConn1.Limit()); got != 250000 {
		t.Fatalf("alice limit=%d want 250000", got)
	}
	if got := int(bobConn1.Limit()); got != 1250000 {
		t.Fatalf("bob limit=%d want 1250000", got)
	}
	if got := float64(carolConn1.Limit()); got < 1e18 {
		t.Fatalf("carol expected unlimited bucket, got %v", got)
	}
}

func TestSameUserDifferentPortsHaveIndependentLimits(t *testing.T) {
	l := New()
	const email = "alice"
	const tag443 = "port-443"
	const tag8443 = "port-8443"

	l.AddInboundLimiter(tag443, 0, []UserInfo{{UID: 1, Email: email, SpeedLimit: 250000}})
	l.AddInboundLimiter(tag8443, 0, []UserInfo{{UID: 1, Email: email, SpeedLimit: 1000000}})

	b443, _, _ := l.GetUserBucket(tag443, email, "198.51.100.1")
	b8443, _, _ := l.GetUserBucket(tag8443, email, "198.51.100.1")
	if b443 == b8443 {
		t.Fatal("different ports for the same email must have separate buckets")
	}
	if int(b443.Limit()) != 250000 || int(b8443.Limit()) != 1000000 {
		t.Fatalf("unexpected port limits: b443=%v b8443=%v", b443.Limit(), b8443.Limit())
	}

	// Auto-speed throttling tag443 must not touch tag8443 or keep tag8443's idle bucket forever.
	l.SetUserSpeed(tag443, email, 100000)
	if int(b443.Limit()) != 100000 {
		t.Fatalf("b443 auto limit=%v want 100000", b443.Limit())
	}
	if int(b8443.Limit()) != 1000000 {
		t.Fatalf("b8443 leaked tag443 auto limit: %v", b8443.Limit())
	}

	// Two OnlineIP sweep cycles make buckets idle: only tag443 is auto-limited and retained.
	l.GetOnlineUsers(tag443)
	l.GetOnlineUsers(tag443)
	l.GetOnlineUsers(tag8443)
	l.GetOnlineUsers(tag8443)
	if _, ok := bucketOf(l, tag443, email); !ok {
		t.Fatal("tag443 auto-limited bucket should survive idle sweep")
	}
	if _, ok := bucketOf(l, tag8443, email); ok {
		t.Fatal("tag8443 idle non-auto-limited bucket should have been cleaned up")
	}
}

func TestSyncInboundLimiterPreservesActiveAutoLimitAndTakesStrictest(t *testing.T) {
	l := New()
	const tag = "in-443"
	const email = "alice__in-443"
	l.AddInboundLimiter(tag, 0, []UserInfo{{UID: 1, Email: email, SpeedLimit: 0}})

	b, _, _ := l.GetUserBucket(tag, email, "192.0.2.50")
	l.SetUserSpeed(tag, email, 200000)
	if int(b.Limit()) != 200000 {
		t.Fatalf("auto limit=%v want 200000", b.Limit())
	}

	// Sync with static=0 must keep auto=200000.
	l.SyncInboundLimiterWithSharedLimit(tag, 0, false, []UserInfo{{UID: 1, Email: email, SpeedLimit: 0}})
	if int(b.Limit()) != 200000 {
		t.Fatalf("sync with 0 clobbered auto limit: %v", b.Limit())
	}

	// Sync with static=500000 (> auto=200000) must keep stricter auto=200000.
	l.SyncInboundLimiterWithSharedLimit(tag, 0, false, []UserInfo{{UID: 1, Email: email, SpeedLimit: 500000}})
	if int(b.Limit()) != 200000 {
		t.Fatalf("sync with 500000 overrode stricter auto limit: %v", b.Limit())
	}

	// Sync with static=100000 (< auto=200000) must tighten to 100000.
	l.SyncInboundLimiterWithSharedLimit(tag, 0, false, []UserInfo{{UID: 1, Email: email, SpeedLimit: 100000}})
	if int(b.Limit()) != 100000 {
		t.Fatalf("sync with 100000 did not tighten limit: %v", b.Limit())
	}

	// Raise static to 500000 while auto=200000 still holds, then clear auto -> restores 500000.
	l.SyncInboundLimiterWithSharedLimit(tag, 0, false, []UserInfo{{UID: 1, Email: email, SpeedLimit: 500000}})
	l.SetUserSpeed(tag, email, 0)
	if int(b.Limit()) != 500000 {
		t.Fatalf("restored limit=%v want 500000", b.Limit())
	}
}

func TestActiveBucketRefSurvivesOnlineIPSweep(t *testing.T) {
	l := New()
	const tag = "long-lived-in"
	const email = "alice__long-lived"
	l.AddInboundLimiter(tag, 0, []UserInfo{{UID: 1, Email: email, SpeedLimit: 0}})

	bucket, hasLimit, reject := l.GetUserBucket(tag, email, "198.51.100.77")
	if !hasLimit || reject || bucket == nil {
		t.Fatalf("GetUserBucket: hasLimit=%v reject=%v bucket=%v", hasLimit, reject, bucket)
	}

	l.AcquireBucketRef(bucket)
	l.GetOnlineUsers(tag)
	l.GetOnlineUsers(tag)
	l.GetOnlineUsers(tag)

	// While a long-lived connection holds a ref, SetUserSpeed must hit the SAME bucket in BucketHub.
	l.SetUserSpeed(tag, email, 125000)
	if got := int(bucket.Limit()); got != 125000 {
		t.Fatalf("long-lived bucket limit=%d want 125000", got)
	}

	l.SetUserSpeed(tag, email, 0)
	l.ReleaseBucketRef(bucket)
	l.GetOnlineUsers(tag)
	if _, ok := bucketOf(l, tag, email); ok {
		t.Fatal("released idle bucket should be cleaned up once online IPs sweep")
	}
}

func TestAcquireConnFallbackTracksUnpushedNonEmptyEmail(t *testing.T) {
	l := New()

	// Empty email never counts.
	if ok, group := l.AcquireConn("vless-in", ""); !ok || group != "" {
		t.Fatalf("empty email AcquireConn=(%v, %q), want (true, \"\")", ok, group)
	}

	// Unpushed non-empty email still counts under fallback key and releases cleanly.
	ok, group := l.AcquireConn("vless-in", "admin")
	if !ok || group != "admin" {
		t.Fatalf("unpushed admin AcquireConn=(%v, %q), want (true, \"admin\")", ok, group)
	}
	if snap := l.ConnCountSnapshot(); snap["admin"] != 1 {
		t.Fatalf("ConnCountSnapshot=%+v want admin=1", snap)
	}

	// Email containing '|' is disambiguated with email| prefix so Master never splits it as "<user>|<nodeID>".
	okPipe, groupPipe := l.AcquireConn("vless-in", "a|b")
	if !okPipe || groupPipe != "email|a|b" {
		t.Fatalf("pipe email AcquireConn=(%v, %q), want (true, \"email|a|b\")", okPipe, groupPipe)
	}
	if snap := l.ConnCountSnapshot(); snap["email|a|b"] != 1 {
		t.Fatalf("ConnCountSnapshot=%+v want email|a|b=1", snap)
	}

	l.ReleaseConn(group)
	l.ReleaseConn(groupPipe)
	if snap := l.ConnCountSnapshot(); snap["admin"] != 0 || snap["email|a|b"] != 0 {
		t.Fatalf("expected counts released to 0, got %+v", snap)
	}
}

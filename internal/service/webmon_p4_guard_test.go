package service

import (
	"strings"
	"testing"
	"time"
)

// 本文件是 v3.12.0「P4 写放大」修复的守卫网。
//
// 隐患（已定位，见 webmon_loop.go 中 pruneMissPaths 的注释）：
// collectRateAlerts **每处理一条 nginx 日志就被调一次**，404 分支调 pruneMissPaths
// 做 O(不同路径数) 的全 map 扫描，且全程持 rateMu。灌 10 万个不同路径的 404
// ⇒ 每条日志遍历 10 万次 ⇒ 3 秒扫描周期内上亿次遍历、CPU 打满，并阻塞其他 IP 的判定。
//
// 三处修复各配守卫：
//   P4-1 限频：TestMissPathPruneIsRateLimited
//   P4-2 准确性：TestMissPathCountStaysAccurate（缓存不能把新路径挡在判定之外）
//   P4-3 上限：TestRateMissPathsCapped
//
// ⚠️ 统计口径（务必先看，否则会误判 FAIL 含义）：
// pruneMissPaths 的**全量扫描次数**有一个绕不开的下界 —— 每次**新路径填满一个空位**，
// 缓存里的计数就偏小，必须重扫校准（否则路径数会停在旧值上 ⇒ 真扫描漏报）。
// 因此「扫描 ≤ 1 次」只对**重复路径**成立；对「每条都是新路径」的洪水，
// 正确的不变式是 **扫描次数 ≤ 路径集合大小（封顶 webmonMissPathMax）**，
// 而不是 ≤ 1 —— 后者要等到淘汰生效（窗口外的路径开始被删）才成立。
// 这也正是修复的收益：10 万路径洪水下扫描次数封顶 200 次，而不是 10 万次。

// flood404 灌 n 条 404（时间都在窗口内）。
// allowAlerts=false 只走 aggregate（测写入侧），true 走 aggregate+collect（模拟 ingestLines）。
func flood404(s *webmonState, ip string, n int, ts time.Time, prefix string, allowAlerts bool) {
	var out []webmonAlertReq
	for i := 0; i < n; i++ {
		h := mkHit(ip, prefix+itoa(i), 404, ts)
		s.mu.Lock()
		s.aggregate(h, ts)
		if allowAlerts {
			s.collectRateAlerts(h, ts, &out)
		}
		s.mu.Unlock()
	}
}

// TestMissPathPruneIsRateLimited 守卫 P4-1：**重复路径绝不再触发全量扫描**。
//
// 这是修复要保证的硬性质：单路径高频 404（DSH 会话过期那种真实场景）与
// 「已经扫过的路径反复命中」都不该付出任何 O(路径数) 代价。
//
// ⚠️ 注入验证：删掉 pruneMissPaths 开头的缓存判断（或把 pruneMissPathGap 设为 0）
// ⇒ 本用例 FAIL（scans 从 0 变成 n）。
func TestMissPathPruneIsRateLimited(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	const n = 5000

	// ① 首次：1 个路径 → 1 次全量扫描（建立缓存）
	flood404(s, "3.3.3.3", 1, now, "/same/path", true)

	s.rateMu.Lock()
	base := s.missPathScans
	s.rateMu.Unlock()

	// ② 同一路径再来 n 次：路径数不变 ⇒ 缓存恒有效 ⇒ **0 次**全量扫描
	for i := 0; i < n; i++ {
		flood404(s, "3.3.3.3", 1, now, "/same/path", true)
	}

	s.rateMu.Lock()
	scans := s.missPathScans - base
	s.rateMu.Unlock()

	if scans != 0 {
		t.Fatalf("🔴 重复路径仍触发全量扫描：%d 条同路径 404 → %d 次扫描（应为 0）—— "+
			"这正是 P4 写放大的原貌：扫描次数随日志条数线性增长", n, scans)
	}
	t.Logf("P4-1 限频生效：%d 条同路径 404 → pruneMissPaths 实际全量扫描 0 次", n)
}

// TestMissPathScansBoundedByCap 守卫 P4-1 的核心收益：
// **即使每条都是新路径，扫描次数也被路径上限封死**（不再随日志条数增长）。
//
// ⚠️ 注入验证：把 webmonMissPathMax 改大（或去掉上限）⇒ scans 会跟着 10 万条涨到 10 万。
func TestMissPathScansBoundedByCap(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	const n = 20000 // 远大于上限
	flood404(s, "3.4.3.4", n, now, "/flood/", true)

	s.rateMu.Lock()
	scans := s.missPathScans
	pathsLen := len(s.rateMissPaths["3.4.3.4"])
	s.rateMu.Unlock()

	if pathsLen > webmonMissPathMax {
		t.Fatalf("🔴 路径集合未封顶：%d（上限 %d）", pathsLen, webmonMissPathMax)
	}
	if scans > int64(webmonMissPathMax) {
		t.Fatalf("🔴 全量扫描次数 %d 超过路径上限 %d —— 上限没起作用，扫描仍随路径数线性增长",
			scans, webmonMissPathMax)
	}
	t.Logf("P4-1 扫描封顶：%d 条**全是新路径**的 404 → 全量扫描 %d 次（路径集合 %d 个，上限 %d）；"+
		"修复前这里是 %d 次", n, scans, pathsLen, webmonMissPathMax, n)
}

// TestMissPathCountStaysAccurate 守卫 P4-2（**准确性 / 漏报风险**）：
// 限频绝对不能把刚写入的新路径挡在判定之外。
//
// 这条直接钉住「真扫描漏报」这个最危险的退化：
//
//	① 首次判定把缓存钉在 1 个路径；
//	② 限频窗口内再写 25 个**不同**路径；
//	③ 立刻判定 ⇒ 必须看到 ≥26 个路径，并真的告警。
//
// ⚠️ 注入验证：把 aggregate 里 c.paths++ 的维护删掉（缓存只靠裁剪校准）⇒
// 第 ③ 步会读到缓存里的 1 ⇒ 本用例 FAIL。
func TestMissPathCountStaysAccurate(t *testing.T) {
	s := newWebmonState()
	t0 := time.Now()

	// ① 钉住缓存
	s.mu.Lock()
	h0 := mkHit("8.8.8.8", "/scan/a", 404, t0)
	s.aggregate(h0, t0)
	var out0 []webmonAlertReq
	s.collectRateAlerts(h0, t0, &out0)
	s.mu.Unlock()

	s.rateMu.Lock()
	cached, ok := s.missPathCache["8.8.8.8"]
	s.rateMu.Unlock()
	if !ok || cached.paths != 1 {
		t.Fatalf("前置条件不成立：缓存未建立（ok=%v %+v）", ok, cached)
	}

	// ② 同一秒内（限频窗口内）再写 25 个不同路径 + 一批重复命中
	ts := t0.Add(time.Second)
	for i := 0; i < 25; i++ {
		flood404(s, "8.8.8.8", 1, ts, "/scan/x"+itoa(i), false)
	}
	for i := 0; i < 60; i++ {
		flood404(s, "8.8.8.8", 1, ts, "/scan/a", false)
	}

	// ③ 立刻判定：必须看到 26 个路径并告警
	ts2 := t0.Add(2 * time.Second)
	s.mu.Lock()
	h := mkHit("8.8.8.8", "/scan/final", 404, ts2)
	s.aggregate(h, ts2)
	var out []webmonAlertReq
	s.collectRateAlerts(h, ts2, &out)
	s.mu.Unlock()

	s.rateMu.Lock()
	seen := s.pruneMissPaths("8.8.8.8", ts2.Add(-webmonRateWindow).Unix(), ts2.Unix())
	actual := len(s.rateMissPaths["8.8.8.8"])
	s.rateMu.Unlock()

	if seen < webmon404PathMin {
		t.Fatalf("🔴 判定只看到 %d 个路径（缓存报告 %d，实际集合 %d）—— "+
			"限频把新写入的路径挡在判定之外 ⇒ **真扫描漏报**", seen, seen, actual)
	}
	if seen != actual {
		t.Fatalf("🔴 缓存值与实际路径集合不一致：缓存报告 %d，实际 %d —— "+
			"判定依据失真", seen, actual)
	}
	found := false
	for _, a := range out {
		if strings.Contains(a.title, "路径扫描") {
			found = true
		}
	}
	if !found {
		t.Fatalf("🔴 26 个不同路径 + 86 次 404 没有触发扫描告警 —— 新路径被缓存挡掉了")
	}
	t.Logf("P4-2 准确性保持：限频窗口内新写入 25 个路径，判定看到 %d 个（与实际集合一致）并告警", seen)
}

// TestRateMissPathsCapped 守卫 P4-3：**路径集合有硬上限，内存不随路径数爆炸**。
//
// 灌 10 万个不同路径 ⇒ rateMissPaths[ip] 长度必须 ≤ webmonMissPathMax；
// 同时**次数**仍要完整记录（否则 10 万路径的攻击会因上限而看起来"没几次"），
// 且判定必须仍然告警（200 ≫ 20，上限不能把真扫描挡掉）。
//
// ⚠️ 注入验证：把 aggregate 里的 len(m) < webmonMissPathMax 判断去掉 ⇒ 本用例 FAIL（长度 100000）。
func TestRateMissPathsCapped(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	const n = 100000
	flood404(s, "6.6.6.6", n, now, "/brute/", false)

	s.rateMu.Lock()
	got := len(s.rateMissPaths["6.6.6.6"])
	hits := len(s.rateHits[rateKeyMiss+"6.6.6.6"])
	s.rateMu.Unlock()

	if got > webmonMissPathMax {
		t.Fatalf("🔴 rateMissPaths 未设上限：灌 %d 个不同路径，实际记录 %d 个（上限 %d）—— "+
			"单 IP 就能把内存与扫描开销撑爆", n, got, webmonMissPathMax)
	}
	if got != webmonMissPathMax {
		t.Fatalf("🔴 上限行为异常：记录 %d 个（期望恰好打满 %d）", got, webmonMissPathMax)
	}
	if hits != n {
		t.Fatalf("🔴 上限影响了次数统计：rateHits 记录 %d 条（应为 %d）—— 次数判据会因此失真", hits, n)
	}

	// 上限不能影响判定：已打满 200 个路径，再来一条必须照旧告警
	var out []webmonAlertReq
	h := mkHit("6.6.6.6", "/brute/after-cap", 404, now)
	s.mu.Lock()
	s.aggregate(h, now)
	s.collectRateAlerts(h, now, &out)
	s.mu.Unlock()
	found := false
	for _, a := range out {
		if strings.Contains(a.title, "路径扫描") {
			found = true
		}
	}
	if !found {
		t.Fatalf("🔴 打满路径上限后不再告警 —— 上限挡掉了真扫描（%d ≫ %d 不该有影响）",
			webmonMissPathMax, webmon404PathMin)
	}
	t.Logf("P4-3 上限生效：%d 个不同路径 → 记录 %d 个、次数 %d 条完整、仍告警", n, got, hits)
}

// TestRateMissPathsCapKeepsThresholdReachable 守卫上限**没有把阈值本身卡死**：
// 上限必须显著大于 webmon404PathMin，否则「达到 20 个路径」的判定会被上限影响。
func TestRateMissPathsCapKeepsThresholdReachable(t *testing.T) {
	if webmonMissPathMax < 10*webmon404PathMin {
		t.Fatalf("🔴 webmonMissPathMax(%d) 不足 webmon404PathMin(%d) 的 10 倍 —— "+
			"上限过小会改变判定语义", webmonMissPathMax, webmon404PathMin)
	}
}

// TestRecord404StaysFastWithManyPaths 守卫「写放大已消除」的性能面：
// 每 IP 攒了 10 万条不同路径的历史之后，**重复命中**的单条处理耗时不得随集合大小线性增长。
//
// ⚠️ 注入验证：拆除限频 ⇒ 10 万路径档每条约 900µs，是本用例阈值的数十倍 ⇒ FAIL。
func TestRecord404StaysFastWithManyPaths(t *testing.T) {
	perLog := func(paths int) time.Duration {
		s := newWebmonState()
		now := time.Now()
		flood404(s, "4.4.4.4", paths, now, "/p/", false)

		const sample = 200
		// 预热：一次真实判定把缓存建立起来（真实环境里这类 ip 早已被判定过多次）
		s.mu.Lock()
		h0 := mkHit("4.4.4.4", "/p/0", 404, now) // 已在集合里 ⇒ 不改变路径数
		s.aggregate(h0, now)
		var warm []webmonAlertReq
		s.collectRateAlerts(h0, now, &warm)
		s.mu.Unlock()

		var out []webmonAlertReq
		start := time.Now()
		for i := 0; i < sample; i++ {
			h := mkHit("4.4.4.4", "/p/"+itoa(i%paths), 404, now) // 重复命中
			s.mu.Lock()
			s.aggregate(h, now)
			s.collectRateAlerts(h, now, &out)
			s.mu.Unlock()
		}
		return time.Since(start) / sample
	}

	small := perLog(100)
	large := perLog(100000) // 集合打满上限 200
	t.Logf("单条日志处理耗时：100 路径 %v，10 万路径（封顶后 200）%v，比值 %.2f",
		small, large, float64(large)/float64(small))
	if large > 5*small+20*time.Microsecond {
		t.Fatalf("🔴 单条日志耗时随路径数增长（100 路径 %v → 10 万路径 %v）—— "+
			"限频或上限没生效，写放大仍在", small, large)
	}
}

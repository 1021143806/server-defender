package service

import (
	"testing"
	"time"
)

// TestSteadyRate404ReachesThreshold 验证：**恒定速率**下 404 判定是否可达。
//
// 背景（20261113）：子代理提出「miss 恒为常数时永远不超过 50」的疑虑。
// 但 pruneHits 返回的是**窗口内总数**，稳态下 miss ≈ 速率 × 窗口长度：
//   速率 1 次/秒 → miss ≈ 300 > 50  ✅ 可达
//   速率 0.1 次/秒 → miss ≈ 30 < 50  ❌ 不可达（低速盲区，但低速本身也不像扫描）
//
// ⭐ 本测试钉住的是「高速恒定扫描必须告警」，防止判定逻辑被误改。
func TestSteadyRate404ReachesThreshold(t *testing.T) {
	s := newWebmonState()
	base := time.Now().Add(-4 * time.Minute)
	// 4 分钟内每 2 秒一条，共 120 条，全部换路径（模拟扫描）
	var last WebHit
	for i := 0; i < 120; i++ {
		ts := base.Add(time.Duration(i) * 2 * time.Second)
		h := mkHit("44.44.44.44", "/p/"+itoa(i), 404, ts)
		s.aggregate(h, ts)
		last = h
	}
	var out []webmonAlertReq
	s.collectRateAlerts(last, base.Add(119*2*time.Second), &out)

	found := false
	for _, a := range out {
		if a.title == "疑似路径扫描" {
			found = true
		}
	}
	if !found {
		t.Fatalf("🔴 4 分钟 120 条换路径的 404 没有触发扫描告警 —— " +
			"pruneHits 返回窗口内总数，稳态应远超 50")
	}
}
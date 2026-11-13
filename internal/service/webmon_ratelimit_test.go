package service

import (
	"strings"
	"testing"
	"time"
)

// mkHit 构造一条访问记录。
func mkHit(ip, path string, status int, ts time.Time) WebHit {
	return WebHit{IP: ip, Domain: "dsh.ptrel.cc.cd", Path: path, Status: status,
		Time: ts.Format("01-02 15:04")}
}

// feed 把若干命中灌进状态（allowAlerts=true 才会触发告警收集）。
func feed(s *webmonState, hits []WebHit, ts time.Time) []webmonAlertReq {
	var out []webmonAlertReq
	for _, h := range hits {
		s.aggregate(h, ts)
		s.collectRateAlerts(h, ts, &out)
	}
	return out
}

// TestSinglePath404DoesNotAlert 守卫：**单路径高频 404 不该告警**。
//
// 缺陷原貌（20261113 实测）：DSH 前端在会话过期后仍轮询旧 sessionId，
// 同一个 /api/dsh/v1/files 连续 404 ⇒ 5 分钟破 50 次 ⇒ 被判「疑似扫描探测」，
// 3 天推送 250 条告警，把真正的安全告警淹了。
//
// ⭐ 判据：**单路径高频 404 = 业务逻辑问题；多路径 404 才是扫描**。
func TestSinglePath404DoesNotAlert(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	var hits []WebHit
	for i := 0; i < 80; i++ {
		hits = append(hits, mkHit("1.2.3.4", "/api/dsh/v1/files", 404, now))
	}
	alerts := feed(s, hits, now)
	for _, a := range alerts {
		if strings.Contains(a.title, "扫描") {
			t.Fatalf("🔴 单路径 404 触发了扫描告警：%s —— "+
				"80 次同一路径的 404 是会话过期之类的业务问题，不是扫描", a.detail)
		}
	}
}

// TestMultiPath404Alerts 守卫：**多路径 404 必须告警**（否则真扫描没人管）。
func TestMultiPath404Alerts(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	var hits []WebHit
	// 60 个不同路径，每个 1 次 = 60 次且 60 个路径
	for i := 0; i < 60; i++ {
		hits = append(hits, mkHit("5.6.7.8", "/admin/"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+"/"+itoa(i), 404, now))
	}
	alerts := feed(s, hits, now)
	found := false
	for _, a := range alerts {
		if strings.Contains(a.title, "路径扫描") {
			found = true
		}
	}
	if !found {
		t.Fatalf("🔴 60 个不同路径的 404 没有触发扫描告警 —— 真扫描会漏掉")
	}
}

// TestAuthFailureAlertsWithoutPathDiversity 守卫：401/403 **不需要**路径多样性。
//
// 与 404 不同：认证失败本身就是探测特征，即使盯着一个登录接口猛试也算。
func TestAuthFailureAlertsWithoutPathDiversity(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	var hits []WebHit
	for i := 0; i < 60; i++ {
		hits = append(hits, mkHit("9.9.9.9", "/api/login", 403, now))
	}
	alerts := feed(s, hits, now)
	found := false
	for _, a := range alerts {
		if strings.Contains(a.title, "扫描探测") {
			found = true
			if !strings.Contains(a.detail, "403") {
				t.Errorf("🔴 告警详情缺状态码分布：%s —— 运维无法判断是 403 还是 404", a.detail)
			}
		}
	}
	if !found {
		t.Fatalf("🔴 同一登录接口连续 60 次 403 没有告警 —— 这是最典型的爆破特征")
	}
}

// Test404PathsExpireWithWindow 守卫：404 路径必须**随窗口淘汰**。
//
// ⚠️ 若路径集合永不清空，攻击者只要历史上扫过 20 个路径，
// 之后任何时候单路径 404 都会被判扫描 ⇒ 退化成改回旧行为。
func Test404PathsExpireWithWindow(t *testing.T) {
	s := newWebmonState()
	old := time.Now().Add(-30 * time.Minute)
	// 先扫 25 个不同路径（已超窗口）
	for i := 0; i < 25; i++ {
		s.aggregate(mkHit("7.7.7.7", "/old/"+itoa(i), 404, old), old)
	}
	// 窗口内：同一路径 80 次
	now := time.Now()
	var hits []WebHit
	for i := 0; i < 80; i++ {
		hits = append(hits, mkHit("7.7.7.7", "/same/path", 404, now))
	}
	alerts := feed(s, hits, now)
	for _, a := range alerts {
		if strings.Contains(a.title, "路径扫描") {
			t.Fatalf("🔴 历史路径没有随窗口淘汰：%s —— "+
				"20 个旧路径让单路径 404 也被判成扫描", a.detail)
		}
	}
}

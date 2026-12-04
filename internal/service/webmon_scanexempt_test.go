package service

import (
	"testing"
	"time"
)

// TestScanAlertExemptsIPWithSuccesses 守卫（方案 B，20261204）：
// **窗口内有成功请求的 IP，其 401 不应触发扫描告警**。
//
// 缺陷原貌：
//
//	60.190.252.186 长期 68614 次请求、99.4% 是 200（Edge 158），
//	但会话过期那几分钟会连续 401（前端轮询+重连），
//	5 分钟 75 次 ⇒ 超阈值 50 ⇒ 误报「疑似扫描探测」。
//
// ⭐ 判据：**扫描器不会成功**——密码猜解拿不到凭据，自然也拿不到 2xx。
func TestScanAlertExemptsIPWithSuccesses(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	ip := "60.190.252.186"

	// 60 次 401 + 5 次 200（会话过期后重连成功的形态）
	for i := 0; i < 60; i++ {
		s.aggregate(mkHit(ip, "/api/dsh/v1/files", 401, now), now)
	}
	for i := 0; i < 5; i++ {
		s.aggregate(mkHit(ip, "/dsh-pet-7340/state", 200, now), now)
	}

	h := mkHit(ip, "/api/dsh/v1/files", 401, now)
	var out []webmonAlertReq
	s.collectRateAlerts(h, now, &out)

	for _, a := range out {
		if a.title == "疑似扫描探测" {
			t.Fatalf("U0001F534 60 次 401 但同窗口有 5 次 200，仍被判为扫描 "+
				"—— 这是会话过期的真人，不是扫描器: %s", a.detail)
		}
	}
}

// TestScanAlertStillFiresForPurScanner 守卫：**纯扫描（无任何成功）仍必须告警**。
//
// ⚠️ 反向场景 —— 否则一个「永远不告警」的实现也能通过上面那条。
func TestScanAlertStillFiresForPurScanner(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	ip := "1.2.3.4"

	// 60 次 401，没有任何 200
	for i := 0; i < 60; i++ {
		s.aggregate(mkHit(ip, "/admin", 401, now), now)
	}

	h := mkHit(ip, "/admin", 401, now)
	var out []webmonAlertReq
	s.collectRateAlerts(h, now, &out)

	found := false
	for _, a := range out {
		if a.title == "疑似扫描探测" {
			found = true
		}
	}
	if !found {
		t.Fatal("U0001F534 纯扫描（60 次 401、无任何成功）没有告警 —— " +
			"豁免规则写过头了")
	}
}

// TestScanAlertFiresWhenSuccessesAreLow 守卫：有成功但 401 极多时**仍要告警**。
//
// ⭐ 这是关键的「不能矫枉过正」场景：
//
//	先登录成功再大量尝试别人账号（已知有效凭据 + 暴力猜解）。
func TestScanAlertFiresWhenSuccessesAreLow(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	ip := "5.6.7.8"

	// 1 次 200 + 400 次 401 ⇒ 超过提高后的阈值 300
	s.aggregate(mkHit(ip, "/", 200, now), now)
	for i := 0; i < 400; i++ {
		s.aggregate(mkHit(ip, "/admin", 401, now), now)
	}

	h := mkHit(ip, "/admin", 401, now)
	var out []webmonAlertReq
	s.collectRateAlerts(h, now, &out)

	found := false
	for _, a := range out {
		if a.title == "疑似扫描探测" {
			found = true
		}
	}
	if !found {
		t.Fatal("U0001F534 400 次 401（已超提高阈值 300）未告警 —— " +
			"「先登录再猜密」这类真威胁会被漏掉")
	}
}

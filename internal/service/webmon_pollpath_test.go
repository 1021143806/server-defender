package service

import (
	"testing"
	"time"
)

// TestPollPathsExcludedFromFreq 守卫：**已知轮询路径不计入频率总量**。
//
// 缺陷原貌（2026-11-14 实测）：
//
//	DSH 前端 /state 每秒轮询一次（/state?timeout=1000 的 1000 就是客户端声明的超时毫秒数），
//	而阈值原为 300 次/5分钟 = 1 次/秒 ⇒ **正常用量恰好卡在临界线**，
//	每隔几分钟就报一次「访问频率异常」，99.98% 是 2xx。
//
// ⭐ 判据：**频率告警要捕的是「异常涨量」，不是「设计上的周期轮询」**。
//
//	排除后不会漏真扫描 —— 扫描的特征是多路径 404，由路径扫描规则覆盖。
func TestPollPathsExcludedFromFreq(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	// 800 次 /state 轮询（超过新阈值 600，但应被排除）
	//
	// ⚠️ 数量必须**超过当前阈值**：旧版用 400 时，取消排除后仍然不会触发（因为 400 < 600），
	//	导致注入测不出问题——实测踩到过。
	for i := 0; i < 800; i++ {
		s.aggregate(mkHit("1.1.1.1", "/dsh-pet-7340/state?since=1&timeout=1000", 200, now), now)
	}
	h := mkHit("1.1.1.1", "/dsh-pet-7340/state?since=1&timeout=1000", 200, now)
	var out []webmonAlertReq
	s.collectRateAlerts(h, now, &out)
	for _, a := range out {
		if a.title == "访问频率异常" {
			t.Fatalf("🔴 轮询路径 /dsh-pet-* 触发了频率告警 —— 400 次轮询是正常业务: %s", a.detail)
		}
	}
}

// TestNonPollPathStillAlerts 守卫：**非轮询路径仍要告警**（别把规则改废了）。
func TestNonPollPathStillAlerts(t *testing.T) {
	s := newWebmonState()
	now := time.Now()
	// 700 次打到非轮询路径（超过新阈值 600）
	for i := 0; i < 700; i++ {
		s.aggregate(mkHit("2.2.2.2", "/api/admin/users", 200, now), now)
	}
	h := mkHit("2.2.2.2", "/api/admin/users", 200, now)
	var out []webmonAlertReq
	s.collectRateAlerts(h, now, &out)
	found := false
	for _, a := range out {
		if a.title == "访问频率异常" {
			found = true
		}
	}
	if !found {
		t.Fatal("🔴 非轮询路径 700 次没有告警 —— 排除规则写过头了，真异常会被漏掉")
	}
}

// TestFreqLimitIsTwoPerSecond 守卫：阈值必须留出余量。
//
// ⚠️ 原值 300 = 1 次/秒，与正常轮询完全重合 ⇒ 必然误报。
func TestFreqLimitIsTwoPerSecond(t *testing.T) {
	// 窗口 5 分钟 = 300 秒；阈值应 ≥ 2 次/秒
	if webmonFreqLimit < 600 {
		t.Fatalf("🔴 频率阈值 %d 次/5分钟 低于 2 次/秒 —— "+
			"正常轮询（1 次/秒）会直接触发误报", webmonFreqLimit)
	}
}

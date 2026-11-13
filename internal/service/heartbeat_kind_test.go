package service

import (
	"strings"
	"testing"
)

// TestHeartbeatBypassesKindWhitelist 守卫：**心跳不能被 report_kinds 白名单挡掉**。
//
// 缺陷原貌（2026-11-13 实踩）：
//
//	给 defender 加了周期心跳，代码写了、编译过了、部署了 —— 但心跳一条没出去。
//	原因：Report() 里有 kind 白名单过滤，而现场配置的 report_kinds 只有
//
//	  [defender.ban, defender.netmon, defender.webmon, defender.procguard, defender.sentinel]
//
//	心跳的 kind 不在里面 ⇒ **静默丢弃**。
//
//	后果：17:51 最后一次业务告警 → 18:25 被判「已失联」（33 分钟无上报）。
//
// ⭐ 判据：**保活信号不能由业务筛选决定** ——
//
//	否则用户只要少勾一项，整台机就永远发不出心跳，而用户根本不知道自己少勾了。
func TestHeartbeatBypassesKindWhitelist(t *testing.T) {
	// 现场真实的白名单（不含心跳）
	allowed := []string{
		"defender.ban", "defender.netmon", "defender.webmon",
		"defender.procguard", "defender.sentinel",
	}
	if !kindAllowed(allowed, heartbeatKind) {
		t.Fatalf("🔴 心跳 %q 被 kind 白名单挡掉了（用户只勾了业务事件）⇒ 永远发不出保活信号", heartbeatKind)
	}
}

// TestHeartbeatKindMatchesConvention 守卫：心跳 kind 必须符合本包的命名约定。
//
// ⚠️ 我第一版写成了 `remote.defender.heartbeat`，与其他 Report 调用的
//
//	`defender.xxx` 不一致 —— 即使不被白名单挡，也会在消息中心落到错误的会话。
func TestHeartbeatKindMatchesConvention(t *testing.T) {
	if !strings.HasPrefix(heartbeatKind, "defender.") {
		t.Fatalf("🔴 心跳 kind %q 不符合本包约定（应以 defender. 开头）", heartbeatKind)
	}
	if strings.Contains(heartbeatKind, "remote.") {
		t.Fatalf("🔴 心跳 kind 含 remote. 前缀 —— 本包不用这个前缀（那是消息中心侧加的 session 标记）")
	}
}

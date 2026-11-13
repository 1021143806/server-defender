package service

import (
	"strings"
	"testing"
	"time"
)

// TestHeartbeatIntervalLeavesMargin 守卫：心跳间隔必须显著小于 PostSup 的失联阈值。
//
// 缺陷原貌（20261113）：本模块只在**事件发生时**上报，
// 而 PostSup 的 CheckSilence 是「30 分钟无任何上报 ⇒ 判失联」。
// 两者组合 ⇒ 一切正常时反而必然误报（单日实测 16 次 offline）。
//
// ⭐ 判据：**「没上报」与「没出问题」是两件事**，现有协议用“有没有消息”反推“还活着吗”，
//
//	只要“一切正常”就一字不发 ⇒ 永远分不开。心跳把“我还在”变成一个主动事件。
//
// ⚠️ 余量必须 ≥2 倍：允许连续丢一次心跳仍不误报（网络抖动、GC 停顿）。
func TestHeartbeatIntervalLeavesMargin(t *testing.T) {
	const postsupSilenceThreshold = 30 * time.Minute // PostSup ingest.go 的默认阈值
	if reportHeartbeatInterval <= 0 {
		t.Fatal("🔴 心跳间隔必须为正")
	}
	if reportHeartbeatInterval*2 > postsupSilenceThreshold {
		t.Fatalf("🔴 心跳间隔 %v 太小余量：PostSup 阈值 %v，至少需要 2 倍余量（当前丢一次心跳就会误报）",
			reportHeartbeatInterval, postsupSilenceThreshold)
	}
	if reportHeartbeatInterval >= postsupSilenceThreshold {
		t.Fatalf("🔴 心跳间隔 %v ≥ PostSup 阈值 %v ⇒ 心跳本身就会迟到",
			reportHeartbeatInterval, postsupSilenceThreshold)
	}
}

// TestHeartbeatUsesInfoLevel 守卫：心跳必须是 info 级。
//
// ⚠️ 用 warn/err 会让心跳占用告警位 —— 与 v3.11.0「不可行动的信息不该占用告警位」冲突。
// 心跳是「一切正常」的信号，不是需要处置的告警。
func TestHeartbeatUsesInfoLevel(t *testing.T) {
	// 心跳的 level/kind 写死在 StartHeartbeat 里，这里查源码确保没被改成 warn/error。
	src := readSourceForTest(t, "reporter.go")
	if !strings.Contains(src, `Report("info", "remote.defender.heartbeat"`) {
		t.Fatal("🔴 心跳必须用 info 级 + 独立 kind（remote.defender.heartbeat）—— " +
			"用 warn/err 会占用告警位，与「不可行动的信息不该占用告警位」冲突")
	}
}

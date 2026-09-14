package service

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 起一个本地 TCP 服务，用于真实探测（不 mock 网络，保证行为级验证）。
//
//	replySSH  = true  → 连接后立即回 SSH banner
//	replyTCP  = true  → 回一段非 SSH 文本（模拟普通 TCP 隧道）
//	两者皆 false      → 接受连接但**什么都不回**（模拟"连上但读超时"→ unknown）
func startProbeServer(t *testing.T, replySSH, replyTCP bool, banner string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				switch {
				case replySSH:
					_, _ = c.Write([]byte(banner))
					// 保持连接一小会儿，模拟真实 sshd
					time.Sleep(200 * time.Millisecond)
				case replyTCP:
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n"))
					time.Sleep(200 * time.Millisecond)
				default:
					// 静默：连接建立但无数据 → 读超时
					time.Sleep(12 * time.Second)
				}
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() { _ = ln.Close() }
}

// TestProbePortUnknownNotTCP 锁定核心 bug：**连上但读超时必须返回 unknown，不得返回 tcp**。
//
// 实踩（20260914）：原实现把「读失败」归入 KindTCP，与「确认不是 SSH」混为一谈。
// 后果：50122（my16 的 SSH 隧道）某轮扫描首连超时被判 tcp →
// **不并入 fail2ban、24h 内不重试** → 该 SSH 端口长时间不被保护。
// 原则：**"不知道"必须与"不是"分开**。
func TestProbePortUnknownNotTCP(t *testing.T) {
	t.Run("连上但无数据_应unknown", func(t *testing.T) {
		port, stop := startProbeServer(t, false, false, "")
		defer stop()
		kind, ok := probePortOnce(port)
		if ok {
			t.Fatalf("不该判定为有效 SSH")
		}
		if kind != KindUnknown {
			t.Fatalf("连上但读超时应为 unknown（无法判定），实际 %q —— "+
				"若为 tcp 则复现了原 bug（把\"不知道\"当成\"确认不是\"）", kind)
		}
	})

	t.Run("连上且回非SSH文本_应tcp", func(t *testing.T) {
		port, stop := startProbeServer(t, false, true, "")
		defer stop()
		kind, ok := probePortOnce(port)
		if ok {
			t.Fatalf("不该判定为有效 SSH")
		}
		if kind != KindTCP {
			t.Fatalf("确认读到非 SSH 数据应为 tcp，实际 %q", kind)
		}
	})

	t.Run("连上且回SSH banner_应ssh", func(t *testing.T) {
		port, stop := startProbeServer(t, true, false, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n")
		defer stop()
		kind, ok := probePortOnce(port)
		if !ok || kind != KindSSH {
			t.Fatalf("应判定为有效 SSH，实际 kind=%q ok=%v", kind, ok)
		}
	})

	t.Run("连不上_应down", func(t *testing.T) {
		// 取一个刚关闭的端口
		port, stop := startProbeServer(t, true, false, "SSH-2.0-x\r\n")
		stop()
		time.Sleep(100 * time.Millisecond)
		kind, ok := probePortOnce(port)
		if ok {
			t.Fatalf("不该判定为有效 SSH")
		}
		if kind != KindDown {
			t.Fatalf("连不上应为 down，实际 %q", kind)
		}
	})
}

// TestProbePortLongBanner 锁定「banner 较长时不得误判」。
//
// 实踩隐患：原实现单次 Read 固定 buf[:32]，且要求 n >= len("SSH-2.0-")；
// 真实 SSH banner 可能很长（Ubuntu 的 OpenSSH 常带发行版后缀），
// 逐字节累积判定比"一次读满固定长度"更稳。
func TestProbePortLongBanner(t *testing.T) {
	long := "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5-with-a-very-long-suffix\r\n"
	port, stop := startProbeServer(t, true, false, long)
	defer stop()
	kind, ok := probePortOnce(port)
	if !ok || kind != KindSSH {
		t.Fatalf("长 banner 应判定为 SSH，实际 kind=%q ok=%v", kind, ok)
	}
}

// TestProbePortRetriesOnUnknown 锁定「unknown/down 会重试」。
//
// 隧道端口首连可能较慢（公网隧道冷启动/唤醒），单次超时不足以判死。
// 构造：第一次连接静默（超时），第二次回 banner → 最终应判 ssh。
func TestProbePortRetriesOnUnknown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	n := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n++
			cur := n
			go func(c net.Conn, cur int) {
				defer c.Close()
				if cur == 1 {
					// 首次静默 → 触发 unknown
					time.Sleep(12 * time.Second)
					return
				}
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.8\r\n"))
				time.Sleep(200 * time.Millisecond)
			}(c, cur)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	// probePort（含重试）应最终判定 SSH
	// 注意：首次 unknown 会等满 frpsSSHProbeTimeout(5s)，故本测试耗时约 5s+
	kind, ok := probePort(port)
	if !ok || kind != KindSSH {
		t.Fatalf("首次超时后应重试并最终判定 SSH，实际 kind=%q ok=%v（重试可能失效）", kind, ok)
	}
}

// TestSyncJailKeepsUnknownPort 锁定「unknown 端口不得被踢出 jail」——**真调用 syncFrpsSSHJailPorts**。
//
// 实踩隐患：若某端口上轮已并入 jail，本轮探测读超时→unknown，
// 且此刻恰不在 listeners（隧道瞬间抖动）→ 按"只保留存活项"会被踢出 → 静默失去保护。
// 原则：**不确定时不动（保留）优于误删（失去保护）**。
//
// ⚠️ 本测试**必须调用真实函数**（通过注入 frpsSSHJailConf 临时路径）。
// 第一版写成"复刻一份保留逻辑再断言"，结果变异（去掉 unsure 判断）**不咬** ——
// 复刻的断言与被测代码是两份独立逻辑，改坏被测代码它照样通过（假网）。
func TestSyncJailKeepsUnknownPort(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "frps-ssh.conf")
	// 既有配置：50122（上轮已并入，本轮探测 unknown 且不在 listeners）
	if err := os.WriteFile(conf, []byte("[frps-ssh]\nenabled = true\nport = 50022,50122,52222\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 注入临时路径 + 屏蔽 reload
	origConf, origReload := frpsSSHJailConf, frpsSSHJailReload
	frpsSSHJailConf = conf
	frpsSSHJailReload = func() {}
	defer func() { frpsSSHJailConf, frpsSSHJailReload = origConf, origReload }()

	// 构造探测结果：50122 = unknown（关键）；50022/52222 本轮未出现在 detected
	sshMu.Lock()
	sshProbes = []PortProbe{
		{Port: 50022, Kind: KindSSH},
		{Port: 50122, Kind: KindUnknown}, // ← 本轮的"不确定"
		{Port: 52222, Kind: KindSSH},
	}
	sshMu.Unlock()
	defer func() {
		sshMu.Lock()
		sshProbes = nil
		sshMu.Unlock()
	}()

	// listeners 故意**不含** 50122（模拟隧道瞬间抖动）→ 只有 unsure 能救它
	detected := []int{50022, 52222}
	listeners := []int{50022, 52222}
	syncFrpsSSHJailPorts(detected, listeners)

	got, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "50122") {
		t.Fatalf("本轮 unknown（且不在 listeners）的端口必须**保留**在 jail 中，"+
			"否则它静默失去 fail2ban 保护。实测配置为:\n%s", got)
	}
	if !strings.Contains(string(got), "50022") || !strings.Contains(string(got), "52222") {
		t.Fatalf("存活端口应保留，实际:\n%s", got)
	}
}

// TestSyncJailDropsConfirmedDeadPort 锁定「**确认**不再监听的端口要被清掉」（防只会加不会减）。
//
// 与上条互补：unknown 要保留、确认失效要清除 —— 两个方向都要钉住，
// 否则"保守保留"会退化成"永不清理"，jail 里堆满早已不存在的端口。
func TestSyncJailDropsConfirmedDeadPort(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "frps-ssh.conf")
	if err := os.WriteFile(conf, []byte("[frps-ssh]\nport = 50022,59999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origConf, origReload := frpsSSHJailConf, frpsSSHJailReload
	frpsSSHJailConf = conf
	frpsSSHJailReload = func() {}
	defer func() { frpsSSHJailConf, frpsSSHJailReload = origConf, origReload }()

	// 59999：既不在 detected、也不在 listeners、也不是 unknown → **确认失效**，应清除
	sshMu.Lock()
	sshProbes = []PortProbe{{Port: 50022, Kind: KindSSH}}
	sshMu.Unlock()
	defer func() { sshMu.Lock(); sshProbes = nil; sshMu.Unlock() }()

	syncFrpsSSHJailPorts([]int{50022}, []int{50022})
	got, _ := os.ReadFile(conf)
	if strings.Contains(string(got), "59999") {
		t.Fatalf("确认不再监听的端口应被清除（否则 jail 会无限堆积死端口）:\n%s", got)
	}
	if !strings.Contains(string(got), "50022") {
		t.Fatalf("存活端口不应被误删:\n%s", got)
	}
}

// TestSyncJailDeltaOnlyWhenChanged 锁定「端口无变化时不写盘不 reload」。
func TestSyncJailDeltaOnlyWhenChanged(t *testing.T) {
	src, err := os.ReadFile("frps_ssh.go")
	if err != nil {
		t.Skip("无法读源码")
	}
	s := string(src)
	if !strings.Contains(s, "if idx >= 0 && lines[idx] == newLine {") {
		t.Error("应在 port 行无变化时直接 return（不写盘、不 reload），避免每日空转")
	}
	if !strings.Contains(s, `exec.Command("fail2ban-client", "reload", "frps-ssh")`) {
		t.Error("端口变化后应 reload frps-ssh")
	}
}

// TestUnknownKindDistinctFromTCP 锁定枚举语义不被合并回去（防回归）。
func TestUnknownKindDistinctFromTCP(t *testing.T) {
	if KindUnknown == KindTCP {
		t.Fatal("KindUnknown 必须与 KindTCP 区分 —— 合并即复现原 bug")
	}
	if KindUnknown == KindDown {
		t.Fatal("KindUnknown 必须与 KindDown 区分（未知 ≠ 确认失效）")
	}
	if string(KindUnknown) != "unknown" {
		t.Fatalf("KindUnknown 的字面值应为 unknown，实际 %q", KindUnknown)
	}
}

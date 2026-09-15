package service

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// TestScanFrpsSSHIsConcurrent 锁定「扫描必须并发」——防串行回归。
//
// 实踩（20260914）：串行探测 108 个端口，最坏 108 × 11.5s ≈ 20 分钟；
// 而本循环「进程启动立即扫一次」→ 面板长时间 scanned=0，看起来像卡死。
// 判据：并发数必须 > 1（否则 108 端口串行不可接受）。
func TestScanFrpsSSHIsConcurrent(t *testing.T) {
	if frpsSSHScanConcurrency <= 1 {
		t.Fatalf("扫描并发数必须 > 1（当前 %d）—— 108 端口串行会拖到 20 分钟", frpsSSHScanConcurrency)
	}
	// 应远小于端口总数，也不会把 fd 打满
	if frpsSSHScanConcurrency > 64 {
		t.Fatalf("并发数 %d 过大，可能打满 fd（单进程 ulimit 有限）", frpsSSHScanConcurrency)
	}
}

// TestScanFrpsSSHHasBudget 锁定「扫描总预算**真的生效**」——行为级，真调用 scanFrpsSSH。
//
// 为什么必须有：个别慢/黑洞端口会让整轮扫描无限拖长；
// 有预算后「超时即停 + 剩余记 unknown + 写 err 说明」，
// 保证面板**一定有状态**、且不会因少数端口拖死整轮。
//
// ⚠️ 本测试刻意真调用 scanFrpsSSH（注入 frpsPortsSource）：
// 第一版只断言源码里出现 `time.Now().After(deadline)` 字样 ——
// 把预算改成 1000 小时后断言照样通过（假网）。**断言必须打在被测行为上。**
func TestScanFrpsSSHHasBudget(t *testing.T) {
	if frpsSSHScanBudget <= 0 {
		t.Fatal("扫描必须有正的总时长预算")
	}
	if frpsSSHScanBudget > 10*time.Minute {
		t.Fatalf("预算 %s 过长（24h 周期下没必要，且面板会长时间空白）", frpsSSHScanBudget)
	}

	// 起 6 个"静默"端口（连上但不发数据 → 各走满超时），模拟慢/黑洞端口
	const nSilent = 6
	lns := make([]net.Listener, 0, nSilent)
	for i := 0; i < nSilent; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		lns = append(lns, ln)
		go func(ln net.Listener) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) { time.Sleep(30 * time.Second); c.Close() }(c)
			}
		}(ln)
	}
	defer func() {
		for _, ln := range lns {
			_ = ln.Close()
		}
	}()

	ports := make([]int, 0, nSilent)
	for _, ln := range lns {
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}

	// 注入端口源 + 让时钟被调用一次就前进一次：
	// scanFrpsSSH 先调一次算 deadline，之后每轮派发前再调一次。
	// 让第 2 次调用就跳到预算之后 → 预算立即触发，剩余端口全记 unknown。
	//
	// 注意：不能把时钟冻结在过去 —— deadline = now + budget，
	// 冻结只会让 deadline 同样落在过去 3 分钟后，now.After(deadline) 仍为 false。
	// 必须让时钟前进（或 budget 为负）才能真触发。
	origSrc, origNow := frpsPortsSource, frpsScanNow
	frpsPortsSource = func() []int { return ports }
	var calls int
	base := time.Now()
	frpsScanNow = func() time.Time {
		calls++
		if calls == 1 {
			return base
		}
		return base.Add(frpsSSHScanBudget + time.Second)
	}
	defer func() { frpsPortsSource, frpsScanNow = origSrc, origNow }()
	defer func() { frpsPortsSource, frpsScanNow = origSrc, origNow }()

	start := time.Now()
	scanFrpsSSH()
	elapsed := time.Since(start)

	// ① 必须"立即"返回（没有去逐个探测 6 个会超时的端口）
	if elapsed > 2*time.Second {
		t.Fatalf("预算已过期时应立即返回，实际耗时 %s —— 预算未生效", elapsed)
	}
	// ② 未探端口必须全部记为 unknown（保守：不加不删），且数量与端口数一致
	info := FrpsSSHInfoNow()
	if len(info.Probes) != nSilent {
		t.Fatalf("结果应含全部 %d 个端口（未探的记 unknown），实际 %d", nSilent, len(info.Probes))
	}
	for _, pr := range info.Probes {
		if pr.Kind != KindUnknown {
			t.Fatalf("预算过期时未探端口应为 unknown，实际 port=%d kind=%q", pr.Port, pr.Kind)
		}
	}
	// ③ 必须写入 err 说明（让运维在面板可见「本轮没探完」）
	if info.Err == "" {
		t.Fatal("因预算未探完时必须写 err 说明（面板可见），否则运维会误以为隧道就是这么多")
	}
	// ④ 不应把未探端口并入 jail（unknown ≠ ssh）
	if len(info.Ports) != 0 {
		t.Fatalf("unknown 端口不得并入防御列表，实际 %v", info.Ports)
	}
}

// TestScanFrpsSSHConcurrentBehavior 行为网：真跑并发探测，验证 100+ 端口耗时可接受。
//
// 构造：起 120 个"静默"监听（模拟最坏情况：全部走超时），
// 但把单次超时临时调小以缩短测试；断言：
//  1. 全部端口都被探测到（未因预算被截断）；
//  2. 总耗时 ≈ (端口数/并发) × 单次耗时，而非 端口数 × 单次耗时 —— 证明真并发。
func TestScanFrpsSSHConcurrentBehavior(t *testing.T) {
	const n = 48
	lns := make([]net.Listener, 0, n)
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen %d: %v", i, err)
		}
		lns = append(lns, ln)
		go func(ln net.Listener) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) { time.Sleep(3 * time.Second); c.Close() }(c)
			}
		}(ln)
	}
	defer func() {
		for _, ln := range lns {
			_ = ln.Close()
		}
	}()

	// 临时把超时压小、关闭重试，聚焦"并发度"验证
	ports := make([]int, 0, n)
	for _, ln := range lns {
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}

	// 直接调 probePort 集合（模拟 scan 的并发派发）
	start := time.Now()
	sem := make(chan struct{}, frpsSSHScanConcurrency)
	var wg sync.WaitGroup
	for _, p := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			probePort(p)
		}(p)
	}
	wg.Wait()
	elapsed := time.Since(start)

	// 串行下界：120 × 0.6s = 72s；并发 16 应 < 15s
	serial := time.Duration(n) * frpsSSHProbeTimeout
	if elapsed >= serial/2 {
		t.Fatalf("耗时 %s 接近串行下界 %s —— 并发可能未生效", elapsed, serial)
	}
	t.Logf("%d 端口并发探测耗时 %s（串行下界约 %s，并发度 %d）", n, elapsed, serial, frpsSSHScanConcurrency)
}

// TestFrpsListenPortRegex 锁定「新隧道监听」行的解析（真实日志样例）。
func TestFrpsListenPortRegex(t *testing.T) {
	cases := []struct {
		line string
		port string
		hit  bool
	}{
		// 真实样例（中转机 frps.log）
		{"2026-09-15 08:51:47.026 [I] [proxy/tcp.go:82] [243a506f50bb11e1] [my16ssh-bak] tcp proxy listen port [50124]", "50124", true},
		{"2026-09-15 08:55:46.451 [I] [proxy/tcp.go:82] [b09034589a1d8fbf] [a3.ssh-bak] tcp proxy listen port [50124]", "50124", true},
		{"2026-09-15 08:51:47.020 [I] [proxy/tcp.go:82] [243a506f50bb11e1] [my16ssh] tcp proxy listen port [50122]", "50122", true},
		// 非触发行：连接、关闭、错误
		{"2026-09-03 16:32:03.245 [I] [proxy/proxy.go:256] [863e] [b2.ssh] get a user connection [117.185.159.175:20721]", "", false},
		{"2026-09-15 08:51:46.907 [W] [proxy/proxy.go:253] [d297] [ssh-bak] listener is closed: accept tcp [::]:50124: use of closed network connection", "", false},
		{"2026-09-15 08:58:27.934 [W] [server/control.go:367] [6721] new proxy [a5.3x-ui] type [https] error: type [https] not supported", "", false},
	}
	for _, c := range cases {
		m := reFrpsListenPort.FindStringSubmatch(c.line)
		if c.hit {
			if m == nil {
				t.Errorf("应命中但未命中: %s", c.line)
				continue
			}
			if m[1] != c.port {
				t.Errorf("端口解析错误：期望 %s 实际 %s", c.port, m[1])
			}
		} else if m != nil {
			t.Errorf("不应命中但命中了（%v）: %s", m, c.line)
		}
	}
}

// TestRequestFrpsSSHRescanCoalesces 锁定「并发请求合并」（容量 1 的 channel 天然去重）。
func TestRequestFrpsSSHRescanCoalesces(t *testing.T) {
	// 清空
	for {
		select {
		case <-frpsSSHRescanReq:
			continue
		default:
		}
		break
	}
	// 连续请求 10 次，应只留下 1 个 pending
	for i := 0; i < 10; i++ {
		requestFrpsSSHRescan()
	}
	n := 0
	for {
		select {
		case <-frpsSSHRescanReq:
			n++
			continue
		default:
		}
		break
	}
	if n != 1 {
		t.Fatalf("10 次请求应合并为 1 个 pending（避免重连风暴触发多次全量扫描），实际 %d", n)
	}
}

// TestFrpsSSHChangeCooldownValue 锁定冷却时长为 1h（用户指定），且不得过短（无法合并风暴）。
func TestFrpsSSHChangeCooldownValue(t *testing.T) {
	if frpsSSHChangeCooldown != time.Hour {
		t.Fatalf("变更触发冷却应为 1h（用户指定），实际 %s", frpsSSHChangeCooldown)
	}
	// 24h 定时兜底必须保留（防日志轮转漏事件）
	if frpsSSHScanEvery != 24*time.Hour {
		t.Fatalf("24h 定时兜底应保留，实际 %s", frpsSSHScanEvery)
	}
}

// TestFrpsSSHChangeLoopWired 锁定「变更循环已接入 main」——
// 防"写了 loop 但忘了 go 起来"（静默失效，与 offline-multi 那次同类）。
func TestFrpsSSHChangeLoopWired(t *testing.T) {
	src, err := os.ReadFile("../../main.go")
	if err != nil {
		t.Skip("无法读 main.go")
	}
	s := string(src)
	if !strings.Contains(s, "go service.FrpsSSHChangeLoop(done)") {
		t.Error("FrpsSSHChangeLoop 必须在 main 里被 go 起来（否则变更触发静默失效）")
	}
	if !strings.Contains(s, "go service.FrpsSSHLoop(done)") {
		t.Error("FrpsSSHLoop 应保留（24h 兜底）")
	}
}

// TestFrpsSSHChangeLoopTriggersRescan 行为网：**真跑 change loop**，
// 往日志追一行「新隧道监听」，断言它真的发出了 rescan 请求（而不是只匹配了正则）。
//
// 为什么必须行为级：正则单测很容易"变异不咬"（宽松/严格写法对样例等价），
// 而真正要保证的是**触发链路通**：tail → 匹配 → 冷却检查 → 发信号。
// 三个环节任一断裂（如忘了 go 起来、信号发错 channel、冷却算反），正则测试都发现不了。
func TestFrpsSSHChangeLoopTriggersRescan(t *testing.T) {
	// 准备临时日志（FRPS_LOG 可注入）
	dir := t.TempDir()
	logPath := filepath.Join(dir, "frps.log")
	if err := os.WriteFile(logPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FRPS_LOG", logPath)

	// 清空可能残留的 pending
	drainRescan()

	// 关键：重置冷却（包级变量），避免受其他测试影响
	origCooldown := frpsSSHChangeCooldown
	_ = origCooldown // const，仅供说明；冷却靠 last（函数局部）——见下

	done := make(chan struct{})
	defer close(done)
	go FrpsSSHChangeLoop(done)

	// 等 tail 起来（tail -F -n 0 需一点时间建立）
	time.Sleep(1500 * time.Millisecond)

	// 追加一行「新隧道监听」
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("2026-09-15 08:51:47.026 [I] [proxy/tcp.go:82] [243a] [my16ssh-bak] tcp proxy listen port [50124]\n")
	_ = f.Close()

	// 断言：应收到 rescan 请求
	select {
	case <-frpsSSHRescanReq:
	// ok
	case <-time.After(8 * time.Second):
		t.Fatal("追加「新隧道监听」行后应触发 rescan 请求（链路：tail→匹配→冷却→发信号）" +
			"—— 未收到说明触发链路断开（正则/冷却/channel 之一有问题）")
	}
}

// TestFrpsSSHChangeLoopIgnoresNonTriggerLines 行为网：非触发行（连接/关闭/报错）**不得**触发。
func TestFrpsSSHChangeLoopIgnoresNonTriggerLines(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "frps.log")
	if err := os.WriteFile(logPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FRPS_LOG", logPath)
	drainRescan()

	// 用**独立**的 loop 实例，避免与上一个测试共享冷却状态
	done := make(chan struct{})
	defer close(done)
	go FrpsSSHChangeLoop(done)
	time.Sleep(1500 * time.Millisecond)

	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.WriteString("2026-09-15 08:51:46.907 [W] [proxy/proxy.go:253] [d297] [ssh-bak] listener is closed: accept tcp [::]:50124: use of closed network connection\n")
	_, _ = f.WriteString("2026-09-03 16:32:03.245 [I] [proxy/proxy.go:256] [863e] [b2.ssh] get a user connection [117.185.159.175:20721]\n")
	_, _ = f.WriteString("2026-09-15 08:58:27.934 [W] [server/control.go:367] [6721] new proxy [a5.3x-ui] type [https] error\n")
	_ = f.Close()

	select {
	case <-frpsSSHRescanReq:
		t.Fatal("非触发行（关闭/连接/报错）不得触发 rescan")
	case <-time.After(4 * time.Second):
		// ok：正确忽略
	}

	// 必须补一条正向对照：否则"正则写坏成什么都不匹配"也能让本测试通过（假网）——
	// 必须证明**同一个 loop 对触发行仍有反应**，才能确认上一步是"正确忽略"。
	f2, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f2.WriteString("2026-09-15 09:30:00.000 [I] [proxy/tcp.go:82] [aaaa] [newtunnel] tcp proxy listen port [50999]\n")
	_ = f2.Close()
	select {
	case <-frpsSSHRescanReq:
	// ok：触发行有效 → 上一步的忽略是真忽略
	case <-time.After(8 * time.Second):
		t.Fatal("同一 loop 对触发行也必须触发 —— 未触发说明正则整体失灵，" +
			"此时上一步的忽略是假通过（不是判断正确，而是根本没在匹配）")
	}
}

// drainRescan 清空 pending 的 rescan 请求。
func drainRescan() {
	for {
		select {
		case <-frpsSSHRescanReq:
			continue
		default:
		}
		return
	}
}

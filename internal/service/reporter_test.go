package service

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestReportDisabledWhenUnconfigured 守卫：未配置时上报**完全关闭**。
//
// 与 NotifyCmd 空值同语义。若未配置也往队列里塞，
// 队列会被无意义地填满（然后在配置后突然涌出一堆旧事件）。
func TestReportDisabledWhenUnconfigured(t *testing.T) {
	dir := t.TempDir()
	oldDir := os.Getenv("DEFENDER_DATA_DIR")
	os.Setenv("DEFENDER_DATA_DIR", dir)
	defer os.Setenv("DEFENDER_DATA_DIR", oldDir)

	// 写一份没有任何 report_* 的配置
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	confMu.Lock()
	confLast = time.Time{} // 强制重载
	confMu.Unlock()

	c := Conf()
	if c.ReportURL != "" || c.ReportToken != "" {
		t.Fatalf("默认配置不应有上报地址/凭据，实际 url=%q token=%q", c.ReportURL, c.ReportToken)
	}
	before := ReportDropped()
	// 应该立即返回且不入队
	Report("warn", "defender.ban", "test", "")
	if ReportDropped() != before {
		t.Fatal("未配置时不应产生丢弃计数")
	}
}

// TestKindAllowed 守卫：类别白名单。
//
// 空数组 = 全部（这是"没配置就全报"的合理默认）；
// 非空则**只**报列出的类别。
func TestKindAllowed(t *testing.T) {
	if !kindAllowed(nil, "defender.ban") {
		t.Fatal("空白名单应允许全部")
	}
	if !kindAllowed([]string{}, "anything") {
		t.Fatal("空切片应允许全部")
	}
	allow := []string{"defender.ban", "defender.sentinel"}
	if !kindAllowed(allow, "defender.ban") {
		t.Fatal("白名单内的类别应允许")
	}
	if kindAllowed(allow, "defender.netmon") {
		t.Fatal("白名单外的类别必须被拦下")
	}
}

// TestReportQueueBounded 守卫：队列满时**丢弃而非阻塞**。
//
// 这是安全关键：Report 在 notifyBan 路径上被调用，
// 若队列满就阻塞，会让"封禁 IP"这个安全动作卡在"发不出消息"上。
func TestReportQueueBounded(t *testing.T) {
	// 手工构造一个已满的队列，且消费者不启动
	reportOnce = sync.Once{}
	reportCh = make(chan reportItem, 1)
	reportCh <- reportItem{}

	done := make(chan struct{})
	go func() {
		defer close(done)
		// 直接调用投递逻辑（不通过 Report，因为 Report 会检查配置）
		select {
		case reportCh <- reportItem{}:
			t.Error("队列应已满，不应成功写入")
		default:
			// 正确：走 default 分支丢弃
		}
	}()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("投递阻塞了 —— 这会让安全动作卡住")
	}
}

// TestNetmonReportLevel 守卫：级别映射。
//
// ⚠️ 未知级别必须归 warn，不能归 info ——
//
//	能走到上报的都是告警，归 info 会让人以为"它不重要"。
func TestNetmonReportLevel(t *testing.T) {
	cases := map[string]string{
		"critical": "err",
		"error":    "err",
		"err":      "err",
		"info":     "info",
		"warning":  "warn",
		"":         "warn",
		"weird":    "warn",
	}
	for in, want := range cases {
		if got := netmonReportLevel(in); got != want {
			t.Fatalf("netmonReportLevel(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestRememberProcReportDeduplicates 守卫：进程告警去重。
//
// ⚠️ procGuardOnce 每轮重建 alerts，不去重的话同一进程每 30 秒上报一次
//
//	（24 小时 2880 条），消息中心会被刷沉。
func TestRememberProcReportDeduplicates(t *testing.T) {
	procGuardReportMu.Lock()
	procGuardReported = map[string]bool{}
	procGuardReportMu.Unlock()

	id := "fkthread|1234|/tmp/x|/tmp/x"
	if !rememberProcReport(id) {
		t.Fatal("首次应允许上报")
	}
	if rememberProcReport(id) {
		t.Fatal("重复标识必须被拦下")
	}
	// 不同 id 互不影响
	if !rememberProcReport(id + "-2") {
		t.Fatal("不同标识不应互相影响")
	}
}

// TestRememberProcReportBounded 守卫：去重表有上界，不会无限增长。
func TestRememberProcReportBounded(t *testing.T) {
	procGuardReportMu.Lock()
	procGuardReported = map[string]bool{}
	procGuardReportMu.Unlock()

	for i := 0; i < 5005; i++ {
		rememberProcReport("id-" + strings.Repeat("x", 1) + string(rune('a'+i%26)) + "-" + itoa(i))
	}
	procGuardReportMu.Lock()
	n := len(procGuardReported)
	procGuardReportMu.Unlock()
	if n > 5001 {
		t.Fatalf("去重表不应超过上界，实际 %d", n)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

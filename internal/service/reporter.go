package service

// reporter.go —— 向 PostSup 消息中心上报事件（v3.11.0）
//
// ── 为什么要有这一层 ──────────────────────────────────────────────
//   defender 的封禁/告警过去只落在本地 data/*.json 与面板里 ——
//   无人盯着面板时，"IP 被封了"和"配置哨兵命中"等于没有通知。
//   用户同时跑着 PostSup（统一运维入口），这里把事件推过去，
//   在消息中心按来源分会话查看。
//
// ── 三条纪律（每一条都对应一个真实风险）─────────────────────────
//
//   ① **绝不阻塞安全动作**
//      封禁 IP 是安全关键路径；上报是"锦上添花"。
//      ⇒ 上报一律在独立 goroutine 里发，**失败只记日志**，
//        绝不让"消息发不出去"影响"IP 到底有没有被封"。
//
//   ② **有界队列，满了就丢**
//      接收端宕机时，若无界堆积会把本进程内存拖爆（defender 是常驻守护进程）。
//      ⇒ 队列上限 256，满了丢弃并计数，日志里能看到丢了多少。
//
//   ③ **不重试**
//      单次失败即丢弃（靠下一次事件补偿）。
//      ⚠️ 重试会在接收端宕机时变成"自己打自己"，把故障放大成风暴。
//
// ── 与既有 NotifyCmd 的关系 ──────────────────────────────────────
//   **并存，不替代**。NotifyCmd 是"执行一条本地命令"（用户自定义，如发短信），
//   本模块是"推给 PostSup"。两者互不影响 —— 用户可能只想要其中一个。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// reportQueue 上报队列（有界）。容量 256 是按「接收端挂 1 分钟内的积压」估的：
// defender 的告警速率是分钟级，256 条足够覆盖任何合理故障窗口。
const reportQueueCap = 256

type reportItem struct {
	Level string
	Kind  string
	Title string
	Body  string
	TS    time.Time
}

var (
	reportOnce    sync.Once
	heartbeatOnce sync.Once
	reportCh      chan reportItem
	reportDrop    int64
	reportDropM   sync.Mutex
	postsupCli    = &http.Client{Timeout: 8 * time.Second}
)

// startReporter 幂等启动上报协程。
//
// ⚠️ 用 sync.Once：调用方可能从多个循环里触发（封禁、netmon、webmon…），
//
//	重复启动会写同一个 channel 出现两个消费者 ⇒ 顺序错乱且丢消息。
func startReporter() {
	reportOnce.Do(func() {
		reportCh = make(chan reportItem, reportQueueCap)
		go func() {
			for it := range reportCh {
				sendReport(it)
			}
		}()
	})
}

// reportHeartbeatInterval 周期心跳间隔。
//
// ⚠⚠ 为什么必须有周期心跳（20261113 实踩）：
//
//	本模块原来**只在事件发生时**才调 Report()。而 PostSup 侧 CheckSilence
//	的判定是「30 分钟无**任何上报**即判失联」。两者组合的后果：
//
//		只要 30 分钟内没有新事件（本机一切正常），就必然诞生一条
//		「来源 XXX 已失联」误报。实测：2026-11-13 单日 16 次 offline + 16 次 recovered。
//
//	⭐ 判据：**「没上报」与「没出问题」是两件事**。而现有协议用“有没有消息”
//	   反推“还活着吗”，只要“一切正常”就一字不发 ⇒ 永远分不开。
//	   心跳就是把“我还在”变成一个**主动事件**。
//
// 阈值关系：心跳 10min vs PostSup 失联阈值 30min，**余量 3 倍**
//
//	允许连丢 2 次心跳才被判失联——网络抖动、短暂拁伤都不会误报。
const reportHeartbeatInterval = 10 * time.Minute

// startHeartbeat 启动周期心跳（幂等，重复调用安全）。
//
// ⚠️ 上报本身仍走 Report()：所以“未配置 = 关闭”与“kind 白名单”两道闸门依然生效，
//
//	无需在这里重复判断。
func StartHeartbeat() {
	heartbeatOnce.Do(func() {
		go func() {
			t := time.NewTicker(reportHeartbeatInterval)
			defer t.Stop()
			for range t.C {
				// info 级：心跳不占告警位，也不应该让人分心。
				Report("info", "defender.heartbeat",
					"server-defender 心跳", "近 10 分钟未产生新事件，本机监控正常运行。")
			}
		}()
	})
}

// Report 上报一条事件（非阻塞，队列满则丢弃并计数）。
//
// ⚠️ 这个函数**必须快速返回**：它在 notifyBan 等同路径上被调用，
//
//	任何阻塞都会直接拖慢封禁动作。
func Report(level, kind, title, body string) {
	c := Conf()
	url := strings.TrimSpace(c.ReportURL)
	token := strings.TrimSpace(c.ReportToken)
	if url == "" || token == "" {
		return // 未配置 = 关闭，与 NotifyCmd 空值同语义
	}
	if !kindAllowed(c.ReportKinds, kind) {
		return
	}
	startReporter()
	select {
	case reportCh <- reportItem{Level: level, Kind: kind, Title: title, Body: body, TS: time.Now()}:
	default:
		// 队列满：丢弃并计数。⚠️ **不阻塞、不重试** —— 见文件头纪律②③。
		reportDropM.Lock()
		reportDrop++
		n := reportDrop
		reportDropM.Unlock()
		// 每丢 50 条提示一次，避免刷屏把日志打爆
		if n%50 == 1 {
			fmt.Printf("[report] 队列已满，累计丢弃 %d 条（接收端可能不可达）\n", n)
		}
	}
}

// kindAllowed 判断类别是否在上报白名单内；空列表 = 全部。
// heartbeatKind 心跳的 kind（与事件 kind 同命名空间，
//
//	但**受 report_kinds 白名单影响的方式不同**）。
const heartbeatKind = "defender.heartbeat"

func kindAllowed(allowed []string, kind string) bool {
	// ⚠⚠ 2026-11-13 实踩：心跳**不受白名单约束**。
	//
	//	原因：report_kinds 是“哪些**事件**要上报”的筛选，而心跳是**保活信号**，
	//	它不是事件。若心跳被白名单挡掉，上游会把“一切正常”误判为“失联”。
	//
	//	⭐ 判据：**保活信号不能由业务筛选决定** —— 否则只要用户只勾了 webmon，
	//	   整台就永远上报不了心跳，而用户根本不会知道自己少勾了一项。
	if kind == heartbeatKind {
		return true
	}
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if a == kind {
			return true
		}
	}
	return false
}

// sendReport 真正发一次 HTTP。
//
// ⚠️ 失败只记日志：这是唯一允许在这里"吞掉错误"的地方 ——
//
//	上报失败是预期内的（接收端可能重启、网络可能抖动），
//	而它没有任何可回滚的后果。
func sendReport(it reportItem) {
	c := Conf()
	payload := map[string]interface{}{
		"level": it.Level,
		"kind":  it.Kind,
		"title": it.Title,
		"body":  it.Body,
		"ts":    it.TS.Format(time.RFC3339),
		// ⚠️ 不传 source：服务端按凭据决定来源，传了也会被忽略。
		//    这里刻意不传，免得后人误以为"改这里能改显示名"。
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimSpace(c.ReportURL), bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Message-Token", strings.TrimSpace(c.ReportToken))

	resp, err := postsupCli.Do(req)
	if err != nil {
		// 只记一次简短日志（不刷屏）：接收端宕机时会持续失败
		fmt.Println("[report] 发送失败:", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		fmt.Println("[report] 被限流（429）：检查 ingest_rate_per_minute 或降低上报频率")
		return
	}
	if resp.StatusCode == http.StatusUnauthorized {
		// ⚠️ 这是**需要人处理**的错误（凭据失效），必须显眼
		fmt.Println("[report] 凭据无效（401）：token 可能已被删除或重建，请重新发放")
		return
	}
	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound {
		fmt.Printf("[report] 非预期状态码 %d\n", resp.StatusCode)
	}
	// 404 = 接收端未开启上报功能。**不刷日志**：这是"没开"而不是"出错"，
	// 每 30 秒打一条会淹没真正的问题。
}

// ReportDropped 返回累计丢弃条数（面板/排障用）。
func ReportDropped() int64 {
	reportDropM.Lock()
	defer reportDropM.Unlock()
	return reportDrop
}

// netmonReportLevel 把 defender 的自定义级别映射成消息中心的四档。
//
// ⚠️ 未知级别一律归 warn（而不是 info）：能进到这里的都是告警，
//
//	归成 info 会让人以为「它不重要」。
func netmonReportLevel(lv string) string {
	switch lv {
	case "critical", "error", "err":
		return "err"
	case "info":
		return "info"
	}
	return "warn"
}

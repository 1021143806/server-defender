// Server Defender — 服务器安全与自愈中心 (Go 版)
// v3.9.0: 修复「归属地查询失败被当成境外」导致国内 IP 永久误封——geo 引入三态 Known
//
//	区分「查询确认」与「查询失败」；未确认结果不落盘（此前失败结论写缓存后读优先、
//	永不重查，一次抖动即永久误封，事故 IP 36.23.226.29）；移除两处「查不到就封」；
//	超时 3s→8s + 双重试。新增白名单通配/CIDR（36.23.x.x 承载手机流量等动态段）。
//	版本号改编译期注入，不再硬编码于此文件。
//
// v3.8.1: 修复 ProcTrace 自身吃 CPU —— loadAuditExecs 调 ausearch 时未加时间窗，
//
//	会全量扫描 /var/log/audit 下全部轮转文件（本机实测 50 个 ≈ 988MB），
//	单次约 6s 打满 1 核，每 60s 一轮 ≈ 吃掉 10% CPU，且输出 251MB/185 万行。
//	因监控行为污染被监控指标，还导致本模块自身反复误报 "CPU≥85%"。
//	加 `-ts recent`（最近 10 分钟）后实测 6.2MB / 0.36s，父链解析功能不变。
//
// v3.8.0: 配置哨兵+出站哨兵——5min 轮询 ~/.dsh 关键配置(settings/credentials/AGENTS.md)，
//
//	哈希 diff+规则扫描抓 dsh2shell 类注入(canary/provider裸IP C2/可疑key/审批never)，
//	命中即自动双向封禁 C2(复用 BlockIP+中转机同步)；另扫描 ESTABLISHED 出站，
//	公网非白名单端口(≥3连接或命中历史C2端口)告警。状态持久化 data/config_sentinel.json。
//
// v3.6.0: 月度流量 L2 归因新增 nftables 计数后端——对不导出 /proc/net/nf_conntrack dump 的
//
//	内核(如阿里云中转机),用隔离表 traffic_mon(仅计数不拦包)按监听端口拿字节归因,
//	自动回退:conntrack 后端不可用即切 nft,无需开 conntrack 记账,保持低负载。
//
// v3.5.1: 月度流量端口明细去 0 字节噪音——仅实际增量>0 才建端口条目，精简 JSON。
// v3.5.0: 月度流量用量统计——L1 网卡月总量(/proc/net/dev 差分,零开销) + L2 按端口/进程
//
//	归因(conntrack 记账,可降级)。网络页新卡片「📊 月度流量用量」,懒加载 /api/traffic。
//
// v3.4.0: WebMon 实例今日请求数去写死,按今日请求数降序动态展示。
// v3.3.1: Reaper 误杀治理——CPU 持续采样确认 + grep/find 遍历参数豁免 + 文案分钟数修正。
// v3.3.0: 执行来源追溯(ProcTrace)——基于 auditd execve 审计，对可疑进程回查父链，
//
//	回答"命令从哪个入口/谁触发进来的"(PAM/SSH/cron/su/systemd 触发判定)。
//
// v3.2.1: 启动面基线(BootGuard)——枚举全部开机执行路径(systemd/cron/sysv/pam/preload/
//
//	profile/module/boot/uefi)，干净机身基线+dirty diff，拦截"开机自动拉起"类持久化。
//
// v3.2.0: 进程级安全(ProcGuard) + 文件完整性(FileIntegrity)——复刻 2026-09-04 Pickai/ComfyUI
//
//	入侵复盘的两个杀招：userland 伪装内核线程检测 + setuid-root 掉包检测 +
//	pacman -Qkk / debsums 系统文件完整性校验。
//
// v3.1.0: SSH 攻击「目标端口」归因——新增 FrpsAttackLoop 解析 frps.log，
//
//	事件流/TOP IP 展示每条攻击命中的目标端口（frp 隧道端口或 :22）。
//
// 结构标准化：数据目录改为「运行目录/data」（DEFENDER_DATA_DIR 可覆盖），不再跟二进制走；
// 清理 internal/store 死代码、根目录旧二进制/备份，补齐 config/logs/skill/doc/test 标准目录。
// 单二进制，内含 Web 面板 + 后台常驻协程：
//   - usernames_loop: journalctl sshd 实时封禁(境外/风暴)
//   - reaper_loop:    巡检收割失控孤儿进程
//   - history_loop:   NetMon 10 分钟采样
//   - webmon_loop:    域名访问监控（nginx 日志 tail / IP 聚合 / 趋势 / 告警）
//   - frps_ssh_loop:  每日识别 frp SSH 隧道端口并同步 frps-ssh 防御(自动) + 端口有效性判定
//   - frps_attack_loop: 实时 tail frps.log 记录 SSH 攻击命中隧道（目标端口归因）
//   - procguard_loop:  进程级安全——userland 伪装内核线程 + setuid-root 掉包检测
//   - fileintegrity_loop: 文件完整性——pacman -Qkk / debsums -c 抓系统文件掉包
//
// 全程仅用 Go 标准库，前端 HTML/CSS/JS/Chart.js 通过 //go:embed 打包。
package main

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"

	"server-defender/internal/handler"
	"server-defender/internal/service"
)

//go:embed internal/static
var staticFS embed.FS

// version 由构建期注入（ldflags -X main.version），唯一手工入口是 capsule.toml 的 version。
// 未注入时回退 "dev"，便于识别非正式构建；不在源码中硬编码版本号（dev-principles §8）。
var version = "dev"

func main() {
	// 前台运行直到收到退出信号；后台协程由 context 控制。
	done := make(chan struct{})
	// 周期心跳：告知 PostSup「还在」。
	//
	// ⚠️ 不能省：本模块只在**事件发生时**上报，而 PostSup 判失联的依据是
	//   「30 分钟无任何上报」⇒ 一切正常时反而必然诞生失联误报
	//   （2026-11-13 单日实测 16 次误报）。详见 reporter.go 的 reportHeartbeatInterval。
	service.StartHeartbeat()
	go service.UsernamesLoop(done)
	go service.ReaperLoop(done)
	go service.HistoryLoop(done)
	// WebMon：域名访问监控（日志文件缺失时静默等待，不影响其他模块）
	go service.WebMonLoop(done)
	// frps-ssh：每日识别 frp SSH 隧道端口并同步 frps-ssh 防御（banner 探测 + 端口有效性判定）
	go service.FrpsSSHLoop(done)
	// frps-ssh-change：tail frps.log，发现「新隧道监听」即触发一次扫描（1h 冷却）——
	// 避免新增 SSH 隧道后要等最长 24h 才纳入 fail2ban（实踩 20260915 50124）
	go service.FrpsSSHChangeLoop(done)
	// traffic：月度流量用量统计（L1 网卡月总量 + L2 按端口/进程归因，低负载 60s 采样）——v3.5.0 新增
	go service.TrafficLoop(done)
	// frps-attack：实时 tail frps.log 记录 SSH 攻击命中隧道（目标端口归因，供事件流/TOP IP 展示）
	go service.FrpsAttackLoop(done)
	// procguard：进程级安全——userland 伪装内核线程 + setuid-root 掉包检测（v3.2.0 新增）
	service.LoadProcGuard()
	go service.ProcGuardLoop(done)
	// fileintegrity：文件完整性校验——pacman -Qkk / debsums -c 抓系统文件掉包（v3.2.0 新增）
	service.LoadFileIntegrity()
	go service.FileIntegrityLoop(done)
	// bootguard：启动面基线——枚举开机执行路径(systemd/cron/sysv/pam/preload/profile/module/boot/uefi)，diff 拦截开机自启木马（v3.2.1 新增）
	service.LoadBootGuard()
	go service.BootGuardLoop(done)
	// proctrace：执行来源追溯——基于 auditd execve 审计，对可疑进程回查父链/触发环节（v3.3.0 新增）
	service.LoadProcTrace()
	go service.ProcTraceLoop(done)
	// configsentinel：配置哨兵+出站哨兵——抓 dsh2shell 类配置注入与 C2 出站，5min 一轮（v3.8.0 新增）。
	// BanHook 注入 handler.BlockIP（本机双向+中转机同步），规避 service→handler 依赖环。
	service.BanHook = handler.BlockIP
	go service.ConfigSentinelLoop(done)

	// 解析静态资源
	sub, err := fs.Sub(staticFS, "internal/static")
	if err != nil {
		fmt.Println("[main] embed fs sub err:", err)
		os.Exit(1)
	}
	staticHandler := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()

	// 静态资源（chart.js / favicon）
	mux.Handle("/chart.umd.js", staticHandler)
	mux.Handle("/favicon.svg", staticHandler)

	// 页面
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(sub, "index.html")
		if err != nil {
			http.Error(w, "index.html not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	})

	// API：聚合数据
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		includeVirtual := r.URL.Query().Get("virtual") == "1"
		handler.WriteJSON(w, handler.DashboardData(includeVirtual))
	})

	// 封禁列表 CSV 导出
	mux.HandleFunc("/api/bans/export", func(w http.ResponseWriter, r *http.Request) {
		handler.ExportBansCSV(w)
	})

	// IP 标记管理（GET 查询 / POST 增改 / DELETE 删除）
	mux.HandleFunc("/api/iptags", handler.HandleIPTags)

	// 手动封禁
	mux.HandleFunc("/api/block_ip", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			handler.WriteJSON(w, map[string]interface{}{"code": 1, "msg": "method not allowed"})
			return
		}
		var req struct {
			IP string `json:"ip"`
		}
		_ = handler.DecodeJSON(r, &req)
		ok, msg := handler.BlockIP(strings.TrimSpace(req.IP))
		code := 0
		if !ok {
			code = 1
		}
		handler.WriteJSON(w, map[string]interface{}{"code": code, "msg": msg})
	})

	// 手动终止进程
	mux.HandleFunc("/api/reaper/kill", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			handler.WriteJSON(w, map[string]interface{}{"code": 1, "msg": "method not allowed"})
			return
		}
		var req struct {
			PID int `json:"pid"`
		}
		_ = handler.DecodeJSON(r, &req)
		ok, msg := handler.KillProcess(req.PID)
		code := 0
		if !ok {
			code = 1
		}
		handler.WriteJSON(w, map[string]interface{}{"code": code, "msg": msg})
	})

	// 域名访问监控（WebMon）：IP 聚合 / 趋势 / 告警
	mux.HandleFunc("/api/webmon", func(w http.ResponseWriter, r *http.Request) {
		handler.WriteJSON(w, handler.WebMonData())
	})

	// 进程级安全（伪内核线程 + setuid-root 掉包）——v3.2.0 新增
	mux.HandleFunc("/api/procguard", handler.ProcGuardDataHandler)
	// 运维确认后重建 setuid 基线（只读基线模型需显式重建）
	mux.HandleFunc("/api/procguard/baseline", handler.RebuildBaselineHandler)

	// 文件完整性（pacman -Qkk / debsums -c 抓系统文件掉包）——v3.2.0 新增
	mux.HandleFunc("/api/fileintegrity", handler.FileIntegrityDataHandler)

	// 启动面基线（systemd/cron/sysv/pam/preload/profile/module/boot/uefi 枚举+diff）——v3.2.1 新增
	mux.HandleFunc("/api/bootguard", handler.BootGuardDataHandler)
	mux.HandleFunc("/api/bootguard/baseline", handler.BootRebuildBaselineHandler)

	// 执行来源追溯（auditd exec 父链回查）——v3.3.0 新增
	mux.HandleFunc("/api/proctrace", handler.ProcTraceDataHandler)

	// 月度流量用量统计（懒加载：进入网络页/切换月份时调用）——v3.5.0 新增
	mux.HandleFunc("/api/traffic", handler.HandleTraffic)

	// 前端日志上报（浏览器 JS 异常 / 环境快照，排查本地渲染问题）
	mux.HandleFunc("/api/client_log", handler.PostClientLog)

	// 调试触发采样：立即产生一个历史采样点（仅本机/受信来源用，用于排障避免等待采样周期）
	mux.HandleFunc("/api/dev/sample", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			handler.WriteJSON(w, map[string]interface{}{"code": 1, "msg": "method not allowed"})
			return
		}
		p := service.SampleHistory()
		points := service.GetHistoryPoints()
		points = append(points, p)
		const retain30d = 4320 // 与服务端 historyRetain 一致（30 天）
		if len(points) > retain30d {
			points = points[len(points)-retain30d:]
		}
		_ = service.SaveHistoryPoints(points)
		handler.WriteJSON(w, map[string]interface{}{"code": 0, "msg": "sampled",
			"tcp_total": p.TCPTotal, "rx_kbs": int(p.RXRate / 1024), "tx_kbs": int(p.TXRate / 1024)})
	})

	port := os.Getenv("PORT")
	if port == "" {
		port = "8899"
	}
	addr := "0.0.0.0:" + port
	fmt.Println("[server-defender]", version, "Go 版启动，监听", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Println("[main] server err:", err)
		os.Exit(1)
	}
}

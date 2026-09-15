package service

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// frps-ssh 隧道自动识别与防御同步。
//
// 背景：frp 隧道定义在客户端(frpc)，frps 服务端无本地静态清单；SSH 转发端口一连接即回
// `SSH-2.0-...` banner，可据此可靠识别。本模块每日一次探测 frps 进程监听的 TCP 端口，
// ① 判定哪些是 SSH 隧道（banner 命中）；② 顺带做端口有效性判定（TCP 连通 + 是否有响应）；
// ③ 把有效 SSH 端口自动并入 fail2ban `frps-ssh` jail 的 port（并保留仍存活的手动基线，清掉失效项）。

const (
	frpsSSHScanEvery    = 24 * time.Hour // 探测节奏：一天一次足够（隧道极少变，省资源）
	frpsSSHProbeTimeout = 5 * time.Second
	frpsSSHBanner       = "SSH-2.0-"
	// 探测重试：隧道端口首次连接可能较慢（公网隧道冷启动/唤醒），单次超时不足以判死。
	frpsSSHProbeRetries = 2
	frpsSSHRetryDelay   = 1500 * time.Millisecond
	// 并发探测数：线上 frps 可监听上百端口，串行会拖到 20 分钟（实踩）。
	frpsSSHScanConcurrency = 16
	// 单轮扫描总预算：超出即停，剩余记 unknown（保守，不动配置），保证面板有状态。
	frpsSSHScanBudget = 3 * time.Minute
)

// frpsSSHJailConf 是 fail2ban frps-ssh jail 配置文件路径。
// 用 var 而非 const：测试可临时替换为临时目录文件，从而**覆盖真实 sync 逻辑**
// （若用 const + 真实路径，测试只能"复刻一份逻辑"，那种断言咬不住 bug —— 已踩过）。
var frpsSSHJailConf = "/etc/fail2ban/jail.d/frps-ssh.conf"

// frpsSSHJailReload 执行 reload（测试中可替换为 no-op，避免真调用 fail2ban-client）。
var frpsSSHJailReload = func() { _ = exec.Command("fail2ban-client", "reload", "frps-ssh").Run() }

// SSHPortKind 单个 frp 端口的类型/有效性判定。
type SSHPortKind string

const (
	KindSSH  SSHPortKind = "ssh"  // 有效 SSH 隧道（连上且回 SSH banner）
	KindTCP  SSHPortKind = "tcp"  // 连上但非 SSH（HTTP/TLS/自定义）
	KindDown SSHPortKind = "down" // 连不上（隧道失效/未监听）
	// ⚠️ unknown 与 tcp 语义**必须区分**（实踩 20260914）：
	//   tcp     = 连上且读到数据、但确认不是 SSH banner → 可安全判定"非 SSH"
	//   unknown = 连上但读取超时/被重置，banner 没拿到 → **无法判定**，不得当 tcp
	// 原实现把读失败归入 tcp → 50122（my16 的 SSH 隧道）某次扫描首连超时被误判 tcp，
	// 不并入 fail2ban 且 24h 内不重试 → 该 SSH 端口长时间不被保护。
	// 原则：**"不知道"必须与"不是"分开** —— 不下结论、不动配置、下轮再试。
	KindUnknown SSHPortKind = "unknown" // 无法判定（连上但读超时/被重置）
	KindSkipped SSHPortKind = "skip"    // 跳过（系统端口等黑名单）
)

// PortProbe 单个端口探测结果。
type PortProbe struct {
	Port int         `json:"port"`
	Kind SSHPortKind `json:"kind"`
}

// FrpsSSHInfo 面板展示用快照。
type FrpsSSHInfo struct {
	Ports  []int       `json:"ports"`  // 判定为有效 SSH 的端口（已并入防御）
	Probes []PortProbe `json:"probes"` // 全部 frp 端口逐项有效性
	At     string      `json:"at"`     // 最近一次探测时间
	Next   string      `json:"next"`   // 下次探测时间
	Err    string      `json:"error"`
}

var (
	sshMu     sync.RWMutex
	sshPorts  []int
	sshProbes []PortProbe
	scannedAt time.Time
	scanErr   string
)

// skipPorts 明确不探测的本机系统端口（即便被 frps 进程看到也跳过，避免误报）。
var skipPorts = map[int]bool{
	22: true, 53: true, 80: true, 443: true, 8443: true,
	5013: true, 8899: true, 7001: true, 3128: true, 3306: true,
}

// DetectedSSHPorts 返回已并入防御的 frp SSH 端口（副本）。
func DetectedSSHPorts() []int {
	sshMu.RLock()
	defer sshMu.RUnlock()
	return append([]int{}, sshPorts...)
}

// FrpsSSHInfoNow 返回当前识别状态快照（供 handler 渲染）。
func FrpsSSHInfoNow() FrpsSSHInfo {
	sshMu.RLock()
	defer sshMu.RUnlock()
	info := FrpsSSHInfo{
		Ports:  append([]int{}, sshPorts...),
		Probes: append([]PortProbe{}, sshProbes...),
		At:     scannedAt.Format("2006-01-02 15:04:05"),
		Err:    scanErr,
	}
	if !scannedAt.IsZero() {
		info.Next = scannedAt.Add(frpsSSHScanEvery).Format("2006-01-02 15:04:05")
	}
	return info
}

// FrpsSSHLoop 周期扫描：启动立即一次 + 每 24h 一次。
// FrpsSSHLoop 周期扫描 + 变更触发：
//
//	· 启动立即一次（覆盖启动前的遗漏）；
//	· 每 frpsSSHScanEvery(24h) 兜底一次（防日志轮转漏事件 / 进程重启期错过）；
//	· 收到 frpsSSHRescanReq（由 FrpsSSHChangeLoop 在「新隧道监听」时发出）立即扫一次。
//
// 三路并存的理由：定时太慢（新增隧道最长裸奔 24h，实踩 50124），
// 纯事件又可能漏（日志 5MB×3 轮转 ≈ 10h 窗口、进程重启期无事件）→ 互补。
func FrpsSSHLoop(done chan struct{}) {
	scanFrpsSSH()
	ticker := time.NewTicker(frpsSSHScanEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			scanFrpsSSH()
		case <-frpsSSHRescanReq:
			fmt.Println("[frps-ssh] 变更触发：开始扫描")
			scanFrpsSSH()
		case <-done:
			return
		}
	}
}

// scanFrpsSSH 扫描 frps 监听端口，识别 SSH 隧道并同步 jail。
//
// **并发 + 总时长上限**（实踩 20260914）：
// 线上 frps 常监听上百个端口（本机实测 108 个）。串行探测时，
// 每个端口最坏 (超时×尝试次数 + 重试间隔)，108 × 11.5s ≈ **20 分钟**，
// 而本循环是「进程启动立即扫一次」→ 面板长时间空白（scanned=0），看起来像卡死。
//
// 故：
//  1. **并发探测**（worker pool，默认 16）—— 把 20 分钟压到 1~2 分钟；
//  2. **总时长上限** frpsSSHScanBudget（默认 3 分钟）—— 超出即停，
//     未探到的端口记 unknown（**保守：既不加也不删**），并写入 err 说明，
//     保证面板**一定有状态**、且不会因个别慢端口拖死整轮。
//
// frpsPortsSource 取 frps 监听端口（var 便于测试注入，覆盖真实 scan 逻辑）。
var frpsPortsSource = frpsListeningPorts

// frpsScanNow 时钟（测试可注入以观察预算行为）。
var frpsScanNow = time.Now

func scanFrpsSSH() {
	ports := frpsPortsSource()
	if len(ports) == 0 {
		setSSHState(nil, nil, "未检测到 frps 监听端口")
		return
	}

	results := make([]PortProbe, len(ports))
	targets := make([]int, 0, len(ports)) // 需要探测的端口索引（跳过 skipPorts）
	for i, p := range ports {
		if skipPorts[p] {
			results[i] = PortProbe{Port: p, Kind: KindSkipped}
			continue
		}
		targets = append(targets, i)
	}

	// worker pool 并发探测；总预算到点即停止派发并等待已派发的收尾
	sem := make(chan struct{}, frpsSSHScanConcurrency)
	var wg sync.WaitGroup
	deadline := frpsScanNow().Add(frpsSSHScanBudget)
	var mu sync.Mutex
	probed := 0

	for _, idx := range targets {
		if frpsScanNow().After(deadline) {
			break // 预算用尽：剩余端口保持零值（下面归一为 unknown）
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			kind, _ := probePort(ports[idx])
			mu.Lock()
			results[idx] = PortProbe{Port: ports[idx], Kind: kind}
			probed++
			mu.Unlock()
		}(idx)
	}
	wg.Wait()

	// 未探到的端口：显式标 unknown（零值 Kind 是空串，需归一到 unknown 语义）
	var ssh []int
	probes := make([]PortProbe, len(ports))
	for i, p := range ports {
		r := results[i]
		if r.Kind == "" {
			r = PortProbe{Port: p, Kind: KindUnknown}
		}
		probes[i] = r
		if r.Kind == KindSSH {
			ssh = append(ssh, p)
		}
	}
	sort.Ints(ssh)

	errMsg := ""
	if probed < len(targets) {
		errMsg = fmt.Sprintf("本轮预算(%s)内仅探测 %d/%d 个端口，其余记为 unknown 下轮重试",
			frpsSSHScanBudget, probed, len(targets))
	}
	setSSHState(ssh, probes, errMsg)
	if len(ssh) > 0 {
		syncFrpsSSHJailPorts(ssh, ports)
	}
}

func setSSHState(ssh []int, probes []PortProbe, errMsg string) {
	sshMu.Lock()
	defer sshMu.Unlock()
	sshPorts = append([]int{}, ssh...)
	sshProbes = append([]PortProbe{}, probes...)
	scannedAt = time.Now()
	scanErr = errMsg
}

// frpsListeningPorts 用 `ss -ltnp` 枚举 frps 进程监听的 TCP 端口。
func frpsListeningPorts() []int {
	out, err := exec.Command("ss", "-ltnp").Output()
	if err != nil {
		return nil
	}
	var ports []int
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "frps") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		addr := f[3] // 如 *:53308 / 0.0.0.0:22 / [::]:22
		idx := strings.LastIndex(addr, ":")
		if idx < 0 || idx == len(addr)-1 {
			continue
		}
		p, err := strconv.Atoi(addr[idx+1:])
		if err != nil || p <= 0 || p > 65535 {
			continue
		}
		ports = append(ports, p)
	}
	return uniqueInts(ports)
}

// probePort 连接目标端口并读首包，返回 (类型, 是否有效SSH)。
//
// 判定规则（**"不知道"必须与"不是"分开** —— 实踩见 KindUnknown 注释）：
//   - 连上且读回 `SSH-2.0-`（不要求换行）        → KindSSH
//   - 连上、读到数据、但**确认**不是 SSH banner   → KindTCP
//   - 连不上（dial 失败）                        → KindDown
//   - 连上但读超时/被重置，没拿到 banner          → KindUnknown（**不并入、不剔除**）
//
// 含重试：隧道端口首连可能较慢（公网隧道冷启动/唤醒），单次超时不足以判死；
// 对 down/unknown 结果重试，只要任一轮拿到**确定**结论（ssh/tcp）即返回。
func probePort(port int) (SSHPortKind, bool) {
	var lastKind SSHPortKind = KindUnknown
	attempts := frpsSSHProbeRetries + 1
	for i := 0; i < attempts; i++ {
		if i > 0 {
			time.Sleep(frpsSSHRetryDelay)
		}
		kind, ok := probePortOnce(port)
		if ok {
			return kind, true // 确认是 SSH
		}
		lastKind = kind
		if kind == KindTCP {
			return kind, false // 已确认读到数据且非 banner，无需重试
		}
		// down / unknown → 可能只是抖动，重试
	}
	return lastKind, false
}

// probePortOnce 单次探测（不含重试）。
//
// 逐字节累积读到 banner 前缀即判定，**不要求一次 Read 拿满固定长度**。
// 实踩：原实现 `n < len("SSH-2.0-")` 判 tcp，且把读失败也归 tcp；
// 而 SSH banner 较长（如 "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.x"）时
// 单次 Read 可能只拿到部分，边界上易误判。
func probePortOnce(port int) (SSHPortKind, bool) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), frpsSSHProbeTimeout)
	if err != nil {
		return KindDown, false
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(frpsSSHProbeTimeout))

	var buf []byte
	tmp := make([]byte, 32)
	for len(buf) < 64 {
		n, rerr := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			// 前缀已命中 → 判定为 SSH，不必等换行
			if strings.HasPrefix(string(buf), frpsSSHBanner) {
				return KindSSH, true
			}
			// 见到换行且前缀不符 → 确认非 SSH
			if strings.IndexByte(string(buf), '\n') >= 0 {
				return KindTCP, false
			}
			continue
		}
		if rerr != nil {
			if len(buf) > 0 {
				// 读到过数据但非 banner → 确认是普通 TCP
				return KindTCP, false
			}
			// 一个字节都没读到（超时/被重置）→ **无法判定**
			return KindUnknown, false
		}
	}
	if strings.HasPrefix(string(buf), frpsSSHBanner) {
		return KindSSH, true
	}
	return KindTCP, false
}

func uniqueInts(in []int) []int {
	m := map[int]bool{}
	var out []int
	for _, v := range in {
		if !m[v] {
			m[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

// syncFrpsSSHJailPorts 把当前有效 SSH 端口并入 fail2ban frps-ssh jail 的 port：
//   - 只并入"仍存活(在 listeners 里)"的既有基线端口，自动清掉不再监听的失效项；
//   - 仅当 port 行实际变化时才写盘 + reload，避免每天空转。
func syncFrpsSSHJailPorts(detected []int, listeners []int) {
	data, err := os.ReadFile(frpsSSHJailConf)
	if err != nil {
		return
	}
	live := map[int]bool{}   // 当前 frps 仍在监听的端口
	unsure := map[int]bool{} // 本轮判定为 unknown 的端口（不确定 → 保守保留，不删）
	for _, p := range listeners {
		live[p] = true
	}
	for _, pr := range FrpsSSHInfoNow().Probes {
		if pr.Kind == KindUnknown {
			unsure[pr.Port] = true
		}
	}
	set := map[int]bool{}
	for _, p := range detected {
		set[p] = true
	}
	lines := strings.Split(string(data), "\n")
	idx := -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "port") && !strings.HasPrefix(t, "#") && strings.Contains(line, "=") {
			idx = i
			// 保留既存端口：仍存活(live) 或 本轮不确定(unsure) 都保留；仅「确认不再监听」才剔除。
			rhs := line[strings.Index(line, "=")+1:]
			for _, f := range strings.FieldsFunc(rhs, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				p, e := strconv.Atoi(strings.TrimSpace(f))
				if e != nil || p <= 0 {
					continue
				}
				if live[p] || unsure[p] {
					set[p] = true
				}
			}
			break
		}
	}
	var sorted []int
	for p := range set {
		sorted = append(sorted, p)
	}
	sort.Ints(sorted)
	newLine := "port = " + intsToCSV(sorted)
	if idx >= 0 && lines[idx] == newLine {
		return // 无变化，不写盘不 reload
	}
	if idx >= 0 {
		lines[idx] = newLine
	} else {
		lines = append(lines, newLine)
	}
	_ = os.WriteFile(frpsSSHJailConf, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	frpsSSHJailReload()
}

func intsToCSV(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

// FrpsSSHPortsSummary 供 handler 组合探针展示文本。
func FrpsSSHPortsSummary() string {
	info := FrpsSSHInfoNow()
	var b strings.Builder
	for _, pr := range info.Probes {
		fmt.Fprintf(&b, ":%d=%s ", pr.Port, pr.Kind)
	}
	return strings.TrimSpace(b.String())
}

// ── 变更触发扫描（20260915）──
//
// 背景：原设计只有 24h 定时扫描 → 新增 SSH 隧道后最长要等 24h 才纳入 fail2ban，
// 期间该端口**裸奔**。而"新增隧道"是常见操作（如 20260915 加的 50124），
// 用户以为加好了，实际防护要等一天。
//
// 方案（用户定）：**不缩短定时周期**，改为「变更时触发 + 1h 冷却」：
//
//	· tail frps.log，命中「新隧道开始监听」行 → 触发一次扫描；
//	· 1h 冷却：frpc 重连风暴会在几分钟内产生多条 listen 行（实测 08:50-08:55 有 6 条），
//	  冷却把抖动合并成一次扫描，避免无谓的全量探测；
//	· 24h 定时**保留为兜底**：日志 5MB×3 轮转 ≈ 10h 窗口，且进程重启期可能错过事件。
//
// 触发行形态（frps.log 真实样例）：
//
//	2026-09-15 08:51:47.026 [I] [proxy/tcp.go:82] [243a...] [my16ssh-bak] tcp proxy listen port [50124]
var reFrpsListenPort = regexp.MustCompile(`\[[^\]]+\] tcp proxy listen port \[(\d+)\]`)

const frpsSSHChangeCooldown = time.Hour // 变更触发的冷却：合并重连风暴

// frpsSSHRescanReq 变更触发的扫描请求信号（容量 1，天然合并并发请求）。
var frpsSSHRescanReq = make(chan struct{}, 1)

// requestFrpsSSHRescan 请求一次（非阻塞）变更触发扫描；已有 pending 则丢弃本请求。
func requestFrpsSSHRescan() {
	select {
	case frpsSSHRescanReq <- struct{}{}:
	default: // 已有待处理请求，合并
	}
}

// FrpsSSHChangeLoop tail frps.log，发现「新隧道监听」即请求扫描（带 1h 冷却）。
// 与 FrpsAttackLoop 并存：两者各自 tail 同一日志，正则互不干扰。
func FrpsSSHChangeLoop(done <-chan struct{}) {
	last := time.Time{}
	for {
		proc := exec.Command("tail", "-F", "-n", "0", frpsLogPath())
		stdout, err := proc.StdoutPipe()
		if err != nil {
			select {
			case <-time.After(frpsConnectEvery):
				continue
			case <-done:
				return
			}
		}
		if err := proc.Start(); err != nil {
			select {
			case <-time.After(frpsConnectEvery):
				continue
			case <-done:
				return
			}
		}
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if !reFrpsListenPort.MatchString(line) {
				continue
			}
			// 冷却：1h 内只记一次（重连风暴合并）
			if time.Since(last) < frpsSSHChangeCooldown {
				continue
			}
			last = time.Now()
			fmt.Printf("[frps-ssh] 检测到新隧道监听，触发扫描（冷却 %s）: %s\n", frpsSSHChangeCooldown, strings.TrimSpace(line))
			requestFrpsSSHRescan()
		}
		_ = proc.Wait()
		select {
		case <-done:
			return
		case <-time.After(frpsConnectEvery):
			// tail 异常退出后自动重启续读
		}
	}
}

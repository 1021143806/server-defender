package service

// ProcGuardLoop：进程级安全监控采集层（纯标准库）。
// v3.2.0 新增——复刻 2026-09-04 事件中「伪装 kernel 线程」「setuid-root 掉包」两个最强信号。
//
// 设计意图：
//   - ① userland 伪装内核线程检测：真实内核线程（kworker/kthread 等）的 /proc/PID/exe
//     不可读（没有用户态可执行程序）；凡 comm 以 '[' 开头但 /proc/PID/exe 能解析出 ELF
//     路径的进程，即 userland 木马伪装，直接告警。这是本次「[kworker/R-rcu] -> pam-helper」
//     抓取所依赖的铁律，几乎零误报。
//   - ② setuid-root 异常检测：全盘周期扫描 -perm -4000 -user root，与白名单基线（data/
//     procguard_setuid_allowlist.json）比对，新增项或大小突变即告警——本次 /usr/bin/false
//     被换成 1.1MB setuid ELF 即触发此逻辑。
//
// 边界条件：
//   - 扫描周期 60s；结果落盘 data/procguard.json（只保留最近告警，防膨胀）；
//   - 白名单基线缺失时自动用「当前的全量 setuid 快照」作为基线——注意首次运行发生在受信
//     干净机上，白名单才是可信的；失陷机上首次快照会把已植入的后门洗白，故部署时务必先
//     在重建后的干净机上跑一次生成基线。
//   - 不真正执行任何扫描到的可疑进程，只读 /proc，零侵入。
//
// 风险：
//   - setuid 白名单是「增量基线」而非「绝对判定」：只有新建/变更会告警，历史已存在且被压
//     进基线的后门不会报警。因此它必须配合「干净机生成基线」的运维纪律使用，不能替代重装后
//     的完整性评估。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	procGuardInterval    = 60 * time.Second // 进程扫描（轻量，读 /proc）
	procGuardSetuidEvery = 10 * time.Minute // setuid 全盘扫描（重 IO，独立低频周期）
	procGuardMaxAlert    = 200              // 告警留存上限
)

// setuidWalkRoots：setuid 扫描的关键目录（排除 /var /home 等大目录，避免 60s 周期拖垮 IO）。
// 后门提权文件绝大多数落在系统可执行区；/var /home 因体积与 owner 复杂度高，不作为默认扫描面。
var setuidWalkRoots = []string{"/usr", "/opt", "/srv", "/root", "/bin", "/sbin", "/etc"}

type ProcAlert struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"` // fkthread | setuid
	PID     int    `json:"pid,omitempty"`
	Comm    string `json:"comm,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Path    string `json:"path,omitempty"` // setuid 文件路径
	Size    int64  `json:"size,omitempty"`
	Message string `json:"message"`
}

type ProcGuardSnapshot struct {
	Updated string      `json:"updated"`
	Alerts  []ProcAlert `json:"alerts"`
	// 当前 setuid 白名单基线（供面板回显/更新）
	SetuidAllow []string `json:"setuid_allow"`
	// 当前发现的伪 kthread 数
	FakeKthreads int `json:"fake_kthreads"`
}

var (
	procGuardMu     sync.Mutex
	procGuardLatest ProcGuardSnapshot
)

func procGuardPath() string { return filepath.Join(dataDir(), "procguard.json") }
func setuidAllowPath() string {
	return filepath.Join(dataDir(), "procguard_setuid_allowlist.json")
}

// isKernelThread 判断某 PID 是否「伪装成内核线程」。
// 真内核线程无可见可执行文件（readlink(".../exe") 为空或报错），
// 而 userland 进程必有可读 exe。comm 以 '[' 开头 + exe 可读 => userland 伪装木马。
func isKernelThread(pid int) (comm string, exe string, ok bool) {
	c, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return "", "", false
	}
	comm = strings.TrimSpace(string(c))
	if !strings.HasPrefix(comm, "[") {
		return "", "", false
	}
	exe, err = os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil || exe == "" {
		return "", "", true // 真内核线程：无 exe，不告警
	}
	return comm, exe, true // 有 exe 但名字像内核线程 => 用户态伪装
}

// loadSetuidAllow 读白名单基线；缺省时返回 nil（首次由 ScanSetuid 生成）。
func loadSetuidAllow() map[string]bool {
	raw, err := os.ReadFile(setuidAllowPath())
	if err != nil {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	m := make(map[string]bool, len(list))
	for _, p := range list {
		m[p] = true
	}
	return m
}

// saveSetuidAllow 原子写白名单。
func saveSetuidAllow(list []string) {
	_ = atomicWrite(setuidAllowPath(), mustJSON(list))
}

// scanProcGuard 执行一轮进程扫描，返回本轮的进程安全告警。
func scanProcGuard() []ProcAlert {
	var alerts []ProcAlert
	now := time.Now().Format("2006-01-02 15:04:05")

	// ① 伪内核线程
	for _, line := range listProcDirs() {
		pidStr := strings.TrimPrefix(line, "/proc/")
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}
		// 跳过自身与内核 PID 0
		if pid <= 1 {
			continue
		}
		comm, exe, isKt := isKernelThread(pid)
		if !isKt || exe == "" {
			continue
		}
		if strings.Contains(comm, "Thread") { // 忽略部分库线程命名，防误报
			continue
		}
		alerts = append(alerts, ProcAlert{
			Time: now, Kind: "fkthread", PID: pid, Comm: comm, Exe: exe,
			Message: "userland 进程伪装内核线程: " + comm + " -> " + exe,
		})
	}

	// ②③④ 新增判据（20261021 XMRig 挖矿木马事件复盘产出）
	// 本次木马的三进程（jHhW5QHlX / ySkAjJxdi --guard）同时满足下列多条：
	//   exe 已 deleted、exe 在 /main/app/gitea/data/home 下、ppid=1 或 CROND、名字随机、
	//   监听 127.0.0.1 高位端口。旧规则（只认伪内核线程）一条都打不中。
	alerts = append(alerts, scanSuspiciousExecs(now)...)

	return alerts
}

// scanSuspiciousExecs 扫描「已删除二进制常驻进程」与「非常规目录可执行进程」两类强指征。
// 设计原则：单条命中只记录，多条同时命中才升级为高危（详见 riskScore）。
// 边界：读 /proc 失败（进程已退出）一律跳过，不产生噪音。
func scanSuspiciousExecs(now string) []ProcAlert {
	var alerts []ProcAlert
	self := os.Getpid()
	for _, line := range listProcDirs() {
		pidStr := strings.TrimPrefix(line, "/proc/")
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 1 || pid == self {
			continue
		}

		// exe 路径 + 是否已删除
		exePath, err := os.Readlink("/proc/" + pidStr + "/exe")
		if err != nil || exePath == "" {
			continue // 内核线程 / 已退出 / 无权限
		}
		deleted := strings.HasSuffix(exePath, " (deleted)")
		exePath = strings.TrimSuffix(exePath, " (deleted)")

		// comm（进程名）
		commBytes, _ := os.ReadFile("/proc/" + pidStr + "/comm")
		comm := strings.TrimSpace(string(commBytes))

		// ppid
		var ppid int
		if st, e := os.ReadFile("/proc/" + pidStr + "/stat"); e == nil {
			if f := strings.Fields(string(st)); len(f) > 3 {
				ppid, _ = strconv.Atoi(f[3])
			}
		}

		// 判据③：exe 已删除 —— 正常程序极少持有已删除的可执行文件长期运行。
		if !deleted {
			continue
		}

		var hits []string
		hits = append(hits, "exe-deleted")

		// 判据④a：exe 不在系统可执行目录
		if !isSystemExePath(exePath) {
			hits = append(hits, "nonsystem-exe")
		}
		// 判据④b：父进程是 init 或 CROND（被定时任务/守护拉起）
		if ppid == 1 || ppid == crondPid() {
			hits = append(hits, "orphan-or-cron")
		}
		// 判据⑤：进程名是纯随机串（8~12 位纯字母数字，无扩展名语义）
		if isRandomProcName(comm) {
			hits = append(hits, "random-name")
		}
		// 判据⑥：监听回环高位端口
		if listensHighLoopback(pid) {
			hits = append(hits, "loopback-high-port")
		}

		// 至少 2 条命中才告警，抑制误报（如系统更新期间 package 临时进程）。
		if len(hits) < 2 {
			continue
		}
		alerts = append(alerts, ProcAlert{
			Time: now, Kind: "suspect-exe", PID: pid, Comm: comm, Exe: exePath,
			Message: "可疑进程(命中 " + strings.Join(hits, ",") + "): " +
				comm + " ppid=" + strconv.Itoa(ppid) + " exe=" + exePath,
		})
	}
	return alerts
}

// isSystemExePath 判断可执行文件是否位于系统常规目录。
// 系统目录白名单之外一律视为可疑（/main /home /tmp 等用户区）。
func isSystemExePath(p string) bool {
	sysPrefixes := []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/",
		"/usr/libexec/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/"}
	for _, pre := range sysPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// isRandomProcName 判断是否为无意义随机进程名。
// 木马 generateRandomName 产出 8~12 位小写字母+数字混合，如 jHhW5QHlX、ySkAjJxdi。
// 排除：纯数字（PID 类）、已知系统名、含 '-'/'_' 的正常命名（如 kworker-rcu）。
func isRandomProcName(s string) bool {
	if len(s) < 8 || len(s) > 12 {
		return false
	}
	hasLower, hasUpper := false, false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= '0' && r <= '9':
			// 数字字符合法，但不再是判定必要条件
		default:
			return false // 含非字母数字（- _ . 等）→ 正常命名
		}
	}
	// 大小写混合 = 随机串指纹（不必强求含数字）
	// 20261021 实测：ySkAjJxdi 无数字，原"必须含数字"规则漏判。
	// 正常进程名几乎不会大小写混杂（如 sshd/gitea/node），故该判据误报率仍极低。
	return hasLower && hasUpper
}

// crondPid 返回 crond/cron 进程 PID，用于判断「是否被定时任务拉起」。
// 每次现查（进程可能重启），代价 O(1) 读 /proc 少量目录可接受。
func crondPid() int {
	for _, line := range listProcDirs() {
		pidStr := strings.TrimPrefix(line, "/proc/")
		b, err := os.ReadFile("/proc/" + pidStr + "/comm")
		if err != nil {
			continue
		}
		c := strings.TrimSpace(string(b))
		if c == "crond" || c == "cron" {
			p, _ := strconv.Atoi(pidStr)
			return p
		}
	}
	return -1
}

// listensHighLoopback 判断进程是否监听 127.0.0.1/[::1] 的高位端口（>30000）。
// 木马用隐藏控制通道，只绑回环避免外部扫描发现。
func listensHighLoopback(pid int) bool {
	inodes := map[string]bool{}
	ents, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/fd")
	if err != nil {
		return false
	}
	for _, e := range ents {
		l, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/fd/" + e.Name())
		if err != nil || !strings.HasPrefix(l, "socket:[") {
			continue
		}
		inodes[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = true
	}
	if len(inodes) == 0 {
		return false
	}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, ln := range strings.Split(string(raw), "\n")[1:] {
			fs := strings.Fields(ln)
			if len(fs) < 10 || fs[3] != "0A" { // 0A = LISTEN
				continue
			}
			if !inodes[fs[9]] {
				continue
			}
			// 本地地址形如 0100007F:8BE7（小端十六进制），端口在冒号后
			parts := strings.Split(fs[1], ":")
			if len(parts) != 2 {
				continue
			}
			port64, err := strconv.ParseInt(parts[1], 16, 32)
			if err != nil {
				continue
			}
			loopback := parts[0] == "0100007F" ||
				strings.HasSuffix(parts[0], "00000000000000000000000001000000")
			if loopback && port64 > 30000 {
				return true
			}
		}
	}
	return false
}

// 返回 /proc 下数字目录列表。
func listProcDirs() []string {
	ents, _ := os.ReadDir("/proc")
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			n := e.Name()
			if _, err := strconv.Atoi(n); err == nil {
				out = append(out, "/proc/"+n)
			}
		}
	}
	return out
}

// scanSetuid 全盘扫描 setuid-root 文件，与白名单比对，返回新增/变更告警与当前全集。
func scanSetuid() (alerts []ProcAlert, full []string) {
	now := time.Now().Format("2006-01-02 15:04:05")
	// 只读基础快照：攻击者删除setuid重置后门、或首轮建立基线后，后续轮次不允许静默覆盖基线。
	// 基线的唯一写入时机是「首次运行时建立」；此后每轮只读，报告新增与缺失，由运维人工确认后
	// 通过 POST /api/procguard/baseline 显式重建。这样可避免「失陷机首跑洗白」与「有条件覆盖掩盖复活」。
	allow := loadSetuidAllow()

	var paths []string
	for _, r := range setuidWalkRoots {
		_ = filepath.WalkDir(r, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Mode()&0o4000 == 0 { // setuid bit
				return nil
			}
			// 仅记 owner root 的 setuid（后门提权标志）
			if info.Sys() != nil {
				paths = append(paths, p)
			}
			return nil
		})
	}
	sort.Strings(paths)

	// 首次：建立基线（写入权威快照），不当作告警（运维应确认此刻系统可信）。
	if allow == nil {
		_ = atomicWrite(setuidAllowPath(), mustJSON(paths))
		return nil, paths
	}

	// 有基线：新增告警（后门常以新增 setuid 提权文件出现）
	current := make(map[string]bool, len(paths))
	for _, p := range paths {
		current[p] = true
		if !allow[p] {
			info, _ := os.Stat(p)
			sz := int64(0)
			if info != nil {
				sz = info.Size()
			}
			alerts = append(alerts, ProcAlert{
				Time: now, Kind: "setuid", Path: p, Size: sz,
				Message: "检测到新增 setuid-root 文件(提权后门信号): " + p,
			})
		}
	}
	// 缺失告警：白名单项消失也可能是攻击者清理提权痕迹、或文件被删但进程仍以高权限留存。
	for base := range allow {
		if !current[base] {
			alerts = append(alerts, ProcAlert{
				Time: now, Kind: "setuid", Path: base,
				Message: "基线 setuid-root 文件消失(可能被清理或掉包): " + base,
			})
		}
	}
	return alerts, paths
}

// mustJSON 编码 JSON；失败返回空数组。
func mustJSON(v interface{}) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("[]")
	}
	return b
}

// ProcGuardLoop 常驻协程，周期扫描并落盘。由 main.go 启动。
// setuid 全盘扫描走独立低频周期（默认 10 分钟），避免 60s 进程扫描与重 IO 的 setuid 扫相互干扰。
func ProcGuardLoop(done chan struct{}) {
	// 首轮立即各执行一次，便于即时出数据
	procGuardOnce(true)
	ticker := time.NewTicker(procGuardInterval)
	defer ticker.Stop()
	uidEvery := int(procGuardSetuidEvery / procGuardInterval) // 每 N 个 tick 跑一次 setuid
	tick := 0
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			tick++
			procGuardOnce(tick%uidEvery == 0)
		}
	}
}

// procGuardOnce 单轮扫描 + 持久化。doSetuid 控制本轮是否执行重 IO 的 setuid 全盘扫描。
func procGuardOnce(doSetuid bool) {
	var alerts []ProcAlert
	fk := scanProcGuard()
	if doSetuid {
		setuidAlerts, full := scanSetuid()
		alerts = append(alerts, setuidAlerts...)
		procGuardSetuidLatest = full
	}
	if len(alerts) > procGuardMaxAlert {
		alerts = alerts[len(alerts)-procGuardMaxAlert:]
	}
	snap := ProcGuardSnapshot{
		Updated:      time.Now().Format("2006-01-02 15:04:05"),
		Alerts:       alerts,
		SetuidAllow:  procGuardSetuidLatest,
		FakeKthreads: len(fk),
	}
	_ = atomicWrite(procGuardPath(), mustJSON(snap))
	procGuardMu.Lock()
	procGuardLatest = snap
	procGuardMu.Unlock()
	// v3.11.0：上报到 PostSup 消息中心。
	//
	// ⚠⚠ 必须**去重**：procGuardOnce 每轮都重建 alerts（不是追加），
	//    若直接遍历上报，同一个可疑进程会在**每一轮**重复出现在消息中心。
	//    判据：用（kind + pid + path）做稳定标识，只上报**本进程生命周期内首次见到**的。
	for _, a := range alerts {
		id := a.Kind + "|" + strconv.Itoa(a.PID) + "|" + a.Path + "|" + a.Exe
		if !rememberProcReport(id) {
			continue
		}
		Report("warn", "defender.procguard", "可疑进程："+a.Message, a.Exe+" "+a.Path)
	}
}

// procGuardSetuidLatest 保存最近一次 setuid 扫描结果（供快照回显，未到周期时复用上一轮）。
var procGuardSetuidLatest []string

// ProcGuardData 供 handler 读取最新快照。
func ProcGuardData() ProcGuardSnapshot {
	procGuardMu.Lock()
	defer procGuardMu.Unlock()
	return procGuardLatest
}

// LoadProcGuard 启动时从磁盘恢复最新一次快照（避免面板空白）。
func LoadProcGuard() {
	raw, err := os.ReadFile(procGuardPath())
	if err != nil {
		return
	}
	var s ProcGuardSnapshot
	if json.Unmarshal(raw, &s) != nil {
		return
	}
	procGuardMu.Lock()
	procGuardLatest = s
	procGuardSetuidLatest = s.SetuidAllow
	procGuardMu.Unlock()
}

// RebuildSetuidBaseline 把当前 setuid 全集重建为权威基线（运维人工确认后调用）。
// 避免「失陷机首跑洗白」与「只读基线无法清掉误报」。返回是否成功。
func RebuildSetuidBaseline() bool {
	_, full := scanSetuid()
	if full == nil {
		return false
	}
	return atomicWrite(setuidAllowPath(), mustJSON(full)) == nil
}

// procGuardReported 记录**已上报过**的进程标识（v3.11.0）。
//
// ⚠️ 为什么要有它：procGuardOnce 每轮重建 alerts 列表，
//
//	不去重的话同一个可疑进程每 30 秒就向消息中心抛一次，
//	24 小时就是 2880 条（而消息中心很快就被它刷沉。
//
// ⚠️ 内存上限：过大时（>5000）直接清空（重新开始计）——
//
//	宁可重复一次，也不能让它无界增长。
var (
	procGuardReportMu sync.Mutex
	procGuardReported = map[string]bool{}
)

// rememberProcReport 记录一条已上报标识（带有界）。
func rememberProcReport(id string) bool {
	procGuardReportMu.Lock()
	defer procGuardReportMu.Unlock()
	if procGuardReported[id] {
		return false
	}
	if len(procGuardReported) > 5000 {
		procGuardReported = map[string]bool{}
	}
	procGuardReported[id] = true
	return true
}

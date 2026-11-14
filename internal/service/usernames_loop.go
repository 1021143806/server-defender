package service

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// usernames.json 状态结构（与 Python 版对齐）。
type UsernamesState struct {
	IPs        map[string]*IPRecord `json:"ips"`
	Whitelist  []string             `json:"whitelist"`
}

type IPRecord struct {
	Users []string `json:"users"`
	// FailTimes 窗口内失败时间戳（ISO8601 秒级），滑动窗口用于速率封禁判据。
	FailTimes []string `json:"fail_times,omitempty"`
	Banned    bool     `json:"banned"`
	Reason    string   `json:"reason,omitempty"`
	Location  string   `json:"location,omitempty"`
	Time      string   `json:"time,omitempty"`
}

const (
	stateFile = "usernames.json"
	banFile   = "perm_ban.txt"
	saveEvery = 30 * time.Second
)

var (
	reFail   = regexp.MustCompile(`Failed password for (?:invalid user )?(\S+) from ([\d\.:a-fA-F]+) port`)
	reAccept = regexp.MustCompile(`Accepted publickey for (\S+) from ([\d\.:a-fA-F]+)`)
	// 密码登录成功：境外 IP 无论密码对错都要封禁（20260828 事件教训）
	reAcceptPass = regexp.MustCompile(`Accepted password for (?:invalid user )?(\S+) from ([\d\.:a-fA-F]+)`)
	ignoreIP     = map[string]bool{"127.0.0.1": true, "::1": true, "127.0.0.2": true}

	stateMu sync.Mutex
)

func statePath() string { return filepath.Join(dataDir(), stateFile) }
func banPath() string   { return filepath.Join(dataDir(), banFile) }

// BanStats 封禁统计快照。
type BanStats struct {
	Total int // perm_ban.txt 总条数（累计封禁 IP 数）
	Today int // 今日新增（按记录时间前缀匹配）
}

// CountBans 统计封禁总数与今日新增。
//
// ⚠️ 为什么在封禁时现算而不缓存：
//	perm_ban.txt 只在封禁时追加，封禁本身就是低频事件（实测数小时几条），
//	2167 行读一遍约 1ms。缓存反而引入“何时失效”的复杂度。
//
// ⚠️ 读取失败返回零值而不报错：统计只是“附加信息”，
//	不能因为它失败就影响封禁通知本身的发送。
func CountBans() BanStats {
	b, err := os.ReadFile(banPath())
	if err != nil {
		return BanStats{}
	}
	today := time.Now().Format("2006-01-02")
	var st BanStats
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		st.Total++
		// 行格式：IP\t原因\t时间\t地点
		if strings.Contains(line, today) {
			st.Today++
		}
	}
	return st
}

// BanFilePath 导出封禁列表路径(供 handler 读取)。
func BanFilePath() string { return banPath() }

// StateFilePath 导出状态文件路径。
func StateFilePath() string { return statePath() }

func loadUsernamesState() *UsernamesState {
	s := &UsernamesState{IPs: map[string]*IPRecord{}}
	data, err := os.ReadFile(statePath())
	if err == nil {
		_ = jsonUnmarshal(data, s)
	}
	if s.IPs == nil {
		s.IPs = map[string]*IPRecord{}
	}
	return s
}

func saveUsernamesState(s *UsernamesState) {
	b, _ := jsonMarshal(s)
	if len(b) > 0 {
		_ = atomicWrite(statePath(), b)
	}
}

// writeBanFile 生成面板读取的封禁列表 (ip\t原因\t时间\t归属地)。
func writeBanFile(s *UsernamesState) {
	var sb strings.Builder
	for ip, rec := range s.IPs {
		if rec.Banned {
			reason := rec.Reason
			if reason == "" {
				reason = fmt.Sprintf("不同账号数:%d", len(rec.Users))
			}
			loc := rec.Location
			if loc == "" {
				loc = "未知"
			}
			sb.WriteString(fmt.Sprintf("%s\t%s\t%s\t%s\n", ip, reason, rec.Time, loc))
		}
	}
	_ = atomicWrite(banPath(), []byte(sb.String()))
}

// isBannedLocal 检查 iptables 是否已存在该 IP 的 DROP 规则（入+出双向，20260831 起双向封禁）。
func isBannedLocal(ip string) bool {
	bin := "iptables"
	if strings.Contains(ip, ":") {
		bin = "ip6tables"
	}
	inOK := runOK(bin, "-C", "INPUT", "-s", ip, "-j", "DROP")
	outOK := runOK(bin, "-C", "OUTPUT", "-d", ip, "-j", "DROP")
	return inOK && outOK
}

// banLocal 本机下发永久封禁（IPv4/IPv6 自适应；入+出双向：INPUT 防扫描连入，OUTPUT 防 C2 回连/矿池上报）。
// 封禁同时持久化到 /etc/iptables/*.rules（配合系统 iptables.service 开机 restore，保证重启不丢）。
func banLocal(ip string) {
	bin := "iptables"
	if strings.Contains(ip, ":") {
		bin = "ip6tables"
	}
	_ = runOK(bin, "-C", "INPUT", "-s", ip, "-j", "DROP")
	_ = runOK(bin, "-A", "INPUT", "-s", ip, "-j", "DROP")
	_ = runOK(bin, "-C", "OUTPUT", "-d", ip, "-j", "DROP")
	_ = runOK(bin, "-A", "OUTPUT", "-d", ip, "-j", "DROP")
	persistIptables(ip)
}

// persistIptables 将当前规则快照写入 /etc/iptables/*.rules，供 iptables.service 开机 restore。
// IPv6 规则写入 ip6tables.rules；IPv4 写入 iptables.rules（文件不存在则跳过，避免无 iptables.service 环境报错）。
// 由 banLocal 在每次封禁后调用，保证自动封禁重启不丢（20260903 手动封禁重启丢失教训）。
func persistIptables(ip string) {
	if strings.Contains(ip, ":") {
		out := runOut(5*time.Second, "ip6tables-save")
		if out != "" {
			_ = os.WriteFile("/etc/iptables/ip6tables.rules", []byte(out), 0o600)
		}
		return
	}
	out := runOut(5*time.Second, "iptables-save")
	if out != "" {
		_ = os.WriteFile("/etc/iptables/iptables.rules", []byte(out), 0o600)
	}
}

// syncRelay 同步封禁到中转机（本机即中转机时跳过，避免自己 ssh 自己）。
func syncRelay(ip string) {
	if isRelaySelf() {
		return
	}
	bin := "iptables"
	if strings.Contains(ip, ":") {
		bin = "ip6tables"
	}
	// 中转机同步：入(INPUT)+出(OUTPUT)+转发(FORWARD) 三链（中转机为网关角色，20260831 双向封禁）
	cmd := fmt.Sprintf(
		"%s -C INPUT -s %s -j DROP >/dev/null 2>&1 || %s -A INPUT -s %s -j DROP; "+
			"%s -C OUTPUT -d %s -j DROP >/dev/null 2>&1 || %s -A OUTPUT -d %s -j DROP; "+
			"%s -C FORWARD -s %s -j DROP >/dev/null 2>&1 || %s -A FORWARD -s %s -j DROP; "+
			"iptables-save >/dev/null",
		bin, ip, bin, ip, bin, ip, bin, ip, bin, ip, bin, ip)
	_ = exec.Command("ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
		"-o", "ConnectTimeout=8", Conf().RelayHost, cmd).Run()
}

// applyAllBans 启动时重放所有已封 IP。
func applyAllBans(s *UsernamesState) {
	for ip, rec := range s.IPs {
		if rec.Banned && !isBannedLocal(ip) {
			banLocal(ip)
		}
	}
	writeBanFile(s)
}

// UsernamesLoop 常驻循环：跟随 journalctl sshd 日志，实时封禁境外/风暴 IP。
func UsernamesLoop(done <-chan struct{}) {
	WriteDefaultConfig()
	state := loadUsernamesState()
	go syncWhitelistToF2B(state.Whitelist) // 启动即同步一次，弥合两套白名单
	prevWL := len(state.Whitelist)
	applyAllBans(state)
	lastSave := time.Now()

	for {
		// 每次迭代重新启动 journalctl -f(可重启续写)；配合 done 退出
		// 同时跟 sshd(RHEL/arch) 与 ssh(Debian/Ubuntu) 两个 unit 名，避免中转机上空转
		proc := exec.Command("journalctl", "-f", "-u", "sshd", "-u", "ssh", "-o", "cat")
		proc.Stdout = nil // 用 pipe 逐行读
		stdout, err := proc.StdoutPipe()
		if err != nil {
			fmt.Println("[usernames] stdout pipe err:", err)
			select {
			case <-time.After(5 * time.Second):
				continue
			case <-done:
				return
			}
		}
		if err := proc.Start(); err != nil {
			fmt.Println("[usernames] start err:", err)
			select {
			case <-time.After(5 * time.Second):
				continue
			case <-done:
				return
			}
		}

		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			stateMu.Lock()
			changed := handleSSHLine(state, line, &lastSave)
			wl := len(state.Whitelist)
			stateMu.Unlock()
			if changed {
				saveUsernamesState(state)
				writeBanFile(state)
			}
			// 白名单增长(新公钥登录) → 同步进 fail2ban ignoreip
			if wl > prevWL {
				prevWL = wl
				stateMu.Lock()
				wlCopy := append([]string(nil), state.Whitelist...)
				stateMu.Unlock()
				go syncWhitelistToF2B(wlCopy)
			}
			// 周期持久化
			if time.Since(lastSave) > saveEvery {
				saveUsernamesState(state)
				lastSave = time.Now()
			}
			select {
			case <-done:
				_ = proc.Process.Kill()
				_ = proc.Wait()
				return
			default:
			}
		}
		_ = proc.Wait()
		select {
		case <-done:
			return
		case <-time.After(3 * time.Second):
			// journalctl 进程异常退出后自动重启
		}
	}
}

func handleSSHLine(state *UsernamesState, line string, lastSave *time.Time) bool {
	// 1) 公钥成功登录 → 自动白名单
	if m := reAccept.FindStringSubmatch(line); m != nil {
		ip := m[2]
		// 用 matchWhitelist 判去重：若该 IP 已被通配条目（如 36.23.x.x）覆盖，
		// 不必再追加一条精确记录，避免白名单被动态 IP 段反复撑大。
		if !ignoreIP[ip] && !matchWhitelist(state.Whitelist, ip) {
			state.Whitelist = append(state.Whitelist, ip)
			fmt.Println("[usernames] auto-whitelist", ip)
		}
		return true
	}
	// 1b) 密码成功登录 → 境外 IP 一律封禁（无论账号密码对不对）
	if m := reAcceptPass.FindStringSubmatch(line); m != nil {
		ip := m[2]
		if ignoreIP[ip] || matchWhitelist(state.Whitelist, ip) {
			return false
		}
		geo := QueryGeo(ip)
		// 未确认归属地时不封（20260916 C1）：查询失败是「不知道」，不是「是境外」。
		// 二者混同会在一次网络抖动后永久误封国内 IP（36.23.226.29 事故）。
		if !geo.Known {
			fmt.Printf("[usernames] geo unknown, skip ban: %s\n", ip)
			return false
		}
		if !geo.IsCN {
			return banIPOnce(state, ip, "境外IP密码登录成功 ("+geo.Location+")", geo.Location)
		}
		return false
	}
	// 2) 失败尝试 → 判定地理与用户名
	m := reFail.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	user, ip := m[1], m[2]
	if ignoreIP[ip] || matchWhitelist(state.Whitelist, ip) {
		return false
	}
	rec, ok := state.IPs[ip]
	if !ok {
		rec = &IPRecord{}
		state.IPs[ip] = rec
	}
	if !containsStr(rec.Users, user) {
		rec.Users = append(rec.Users, user)
	}
	geo := QueryGeo(ip)

	// 请求速率爆破计数（堵"国内 IP 高频单账号/多账号"盲区；与 geo 无关，境内境外一视同仁）
	// 60 分钟 1000 次为宽松阈值，避免智能体尝试旧密码等少量合理失败被误封。
	cfg := Conf()
	if cfg.RateThreshold > 0 {
		now := time.Now()
		window := time.Duration(cfg.RateWindowMin) * time.Minute
		if window <= 0 {
			window = 60 * time.Minute
		}
		rec.FailTimes = append(rec.FailTimes, now.Format(time.RFC3339))
		// 滑动窗口：丢弃窗口外旧时间戳
		kept := rec.FailTimes[:0]
		for _, s := range rec.FailTimes {
			if t, err := time.Parse(time.RFC3339, s); err == nil && now.Sub(t) <= window {
				kept = append(kept, s)
			}
		}
		rec.FailTimes = kept
		if len(rec.FailTimes) >= cfg.RateThreshold {
			return banIPOnce(state, ip, fmt.Sprintf("高频爆破 (%d m内%d次)", cfg.RateWindowMin, len(rec.FailTimes)), geo.Location)
		}
	}

	shouldBan := false
	reason := ""
	// 未确认归属地时不封（20260916 C1）：移除此前的「归属地未知IP拦截」分支——
	// 它把「不知道」当成一个可封类别，与 frps-ssh 探测「不知道≠不是」是同一教训。
	// 真实高风险行为（高频爆破/用户名风暴）仍由下方分支独立判定，不受此影响。
	if !geo.Known {
		fmt.Printf("[usernames] geo unknown, skip geo-ban: %s\n", ip)
	} else if !geo.IsCN {
		shouldBan = true
		reason = "境外IP拦截 (" + geo.Location + ")"
	} else if len(rec.Users) > cfg.Threshold {
		shouldBan = true
		reason = fmt.Sprintf("用户名风暴 (不同账号:%d)", len(rec.Users))
	}
	if shouldBan {
		return banIPOnce(state, ip, reason, geo.Location)
	}
	return false
}

// geoUnknown 判定归属地是否为「未确认」（查询失败/上游无数据）。
// 保留供展示层标注使用；封禁判定已改为直接依据 geo.Known（见 handleSSHLine）。
func geoUnknown(geo GeoInfo) bool {
	return !geo.Known
}

// banExecutor 把「实际下发封禁」抽成可替换钩子：默认走真实 iptables/ssh（生产路径），
// 测试中可替换为记录器，避免在测试机上真的改防火墙或 SSH 到中转机。
// 存在的理由：banIPOnce 的判定路径是本项目最重要的回归面，必须能在无副作用下被断言。
var banExecutor = func(ip string) {
	if !isBannedLocal(ip) {
		banLocal(ip)
	}
	syncRelay(ip)
}

// banIPOnce 封禁一个 IP（去重），下发本机 iptables 并同步中转机。
func banIPOnce(state *UsernamesState, ip, reason, location string) bool {
	rec, ok := state.IPs[ip]
	if !ok {
		rec = &IPRecord{}
		state.IPs[ip] = rec
	}
	rec.Location = location
	if rec.Banned {
		return false
	}
	rec.Banned = true
	rec.Reason = reason
	rec.Time = time.Now().Format("2006-01-02 15:04:05")
	banExecutor(ip)
	fmt.Printf("PERM-BANNED [%s] %s\n", reason, ip)
	go notifyBan(ip, reason, rec.Location, rec.Time)
	go collectEvidence(ip, reason)
	return true
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// matchWhitelist 判定 IP 是否命中白名单，支持三种写法（20260916 引入）：
//
//	精确  115.199.199.246
//	前缀  36.23.x.x       —— 用于运营商动态 IP 段（如手机流量），避免逐 IP 加白
//	网段  36.23.226.0/24  —— 标准 CIDR
//
// 语义：命中即「永不封禁」，调用方在 handleSSHLine 各分支入口统一豁免。
// 安全边界：通配是有意放宽（20260916 用户确认采用 36.23.x.x 作为手机卡段）；
// 因此本函数只做「是否豁免」判定，不承担收紧职责，收紧由调用方规则决定。
func matchWhitelist(list []string, ip string) bool {
	if len(list) == 0 || ip == "" {
		return false
	}
	for _, entry := range list {
		v := strings.TrimSpace(entry)
		if v == "" {
			continue
		}
		// 精确匹配（含 IPv6 字面量）
		if v == ip {
			return true
		}
		// CIDR 匹配
		if strings.Contains(v, "/") {
			if _, ipnet, err := net.ParseCIDR(v); err == nil && ipnet.Contains(net.ParseIP(ip)) {
				return true
			}
			continue
		}
		// 通配匹配：仅支持 a.b.x.x 形式（每段可为字面值或 x/X/*）
		if matchIPv4Wildcard(v, ip) {
			return true
		}
	}
	return false
}

// matchIPv4Wildcard 匹配形如 36.23.x.x 的 IPv4 通配模式。
// 段数不等或非 IPv4 时返回 false；段内字符只接受十进制数字、x、X、*。
func matchIPv4Wildcard(pattern, ip string) bool {
	pParts := strings.Split(pattern, ".")
	iParts := strings.Split(ip, ".")
	if len(pParts) != 4 || len(iParts) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		p := pParts[i]
		if p == "x" || p == "X" || p == "*" {
			continue
		}
		if p != iParts[i] {
			return false
		}
	}
	return true
}
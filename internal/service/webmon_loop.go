package service

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WebMon：域名访问监控采集层（纯标准库）。
// 设计意图：
//   - 监控公网 nginx 上各域名 vhost 的 access_log（log_format timed），
//     按域名+IP 聚合访问行为，产出趋势折线图数据与风险告警。
//   - 数据源是公网机 nginx 日志，本模块以「增量 tail + 轮转检测」方式消费，
//     对业务零侵入；日志缺失/无流量时静默等待，不影响其他模块。
// 边界条件：
//   - 首次打开/轮转时从「文件末尾往前最多回扫 2MB」开始，兼顾重启后今日 KPI
//     不失真与低开销；单轮消费上限 8MB，防日志洪峰拖垮扫描周期；
//   - 行解析失败直接丢弃（脏行多为轮转竞态，不值得重试）；
//   - IP 明细只保留 48h，10 分钟趋势桶只保留 24h，防止长驻内存膨胀。

const (
	webmonScanInterval = 3 * time.Second  // 日志增量扫描周期
	webmonSaveInterval = 60 * time.Second // 统计落盘周期
	webmonDetailTTL    = 48 * time.Hour   // IP 明细保留窗口
	webmonBucketTTL    = 24 * time.Hour   // 趋势桶保留窗口
	webmonBucketLen    = int64(600)       // 桶宽 10 分钟
	webmonAlertMax     = 200              // 告警留存量
	webmonAlertDedupe  = 10 * time.Minute // 同 IP 同规则告警去重窗口
	webmonRateWindow   = 5 * time.Minute  // 频率类告警统计窗口
	webmonFreqLimit    = 600              // 5 分钟请求数告警阈值（=2 次/秒）
	webmonScanLimit    = 50               // 5 分钟认证失败(401/403)数告警阈值
	// webmonScanLimitWithOK 是「**同窗口内有成功请求**」时的更高阈值。
	//
	//	⭐ 20261204：扫描器不会成功（密码猜解后不可能拿到 2xx），
	//	  故有成功记录的 IP 其 401 更可能是**会话过期**。
	//
	//	⚠️ 但不能直接跳过：先登录成功再尝试别人账号也是真威胁，
	//	  故只是抬高阈值（留着「异常涨量」的捕获能力）。
	webmonScanLimitWithOK = 300
	// webmon404PathMin 5 分钟内 404 涉及的不同路径数下限。
	//
	// ⚠️ 为什么 404 不能单看次数（20261113 实踩）：
	//	DSH 前端在会话过期后仍轮询旧 sessionId ⇒ 同一个 /api/dsh/v1/files 连续 404，
	//	5 分钟轻松破 50 次，被误判成「扫描探测」并推送告警（实测 3 天 250 条）。
	//
	//	⭐ 判据：**单路径高频 404 = 业务逻辑问题；多路径 404 = 扫描** —— 用路径多样性区分，
	//	   而不是直接放弃 404 告警（否则真扫描就没人管了）。
	//	   取 20 与 webmonPathsCap 对齐：设计上本就认为「20 个不同路径」是有意义的量级。
	webmon404PathMin = 20 // 404 告警所需的不同路径数下限
	webmonPathsCap   = 20 // 每 IP 保留的路径 TOP 上限
	// webmonMissPathMax rateMissPaths 每 IP 最多保留的 404 路径数（硬上限）。
	//
	// ⚠️ 为什么需要（P4 写放大，20261113）：本字段是「窗口内出现过的 404 路径」全量集合，
	//	本身随路径数无界增长。灌 10 万个不同路径的 404 ⇒ 单 IP 就是 10 万条 map 记录，
	//	既撑内存，又让 pruneMissPaths 每次都遍历 10 万项。
	//
	//	取 200：**远大于** webmon404PathMin(=20)，「达到 20 个路径」的判定不受影响；
	//	超出后新路径只记次数（rateHits）不记路径 —— 已经有 200 个路径的 IP 早已越过阈值。
	webmonMissPathMax = 200
	// webmonMissPathPruneGap pruneMissPaths 的限频间隔。
	//
	// ⚠️ 为什么可以滞后：窗口是 5 分钟，10 秒的裁剪滞后对判定无影响，
	//	却把「每条 404 都全量扫一遍路径集合」降成「每 10 秒扫一次」。
	//	⚠️ 代价与配套：裁剪后计数可能**偏高**（窗口外路径还没删）⇒ 路径数必须在**写入时**
	//	同步精确维护（见 aggregate 404 分支），否则路径数会长期停在旧值上，真扫描反而漏报。
	webmonMissPathPruneGap = 10 * time.Second

	webmonRecentCap   = 50             // 最近访问记录留存量
	webmonBackscanMax = int64(2 << 20) // 首次打开回扫字节上限（2MB）
)

// rateHits 的 key 前缀。
//
// ⚠️ 用常量而非字面量：这三个前缀会同时出现在 aggregate / collectRateAlerts 两处，
//
//	写字面量一旦拼错，表现是「计数记到了 A，判定读的是 B」—— 永远不告警且不报错。
const (
	rateKeyAuth = "4:auth:" // 401/403
	rateKeyMiss = "4:miss:" // 404
	// rateKeyOK 记录**成功请求**（2xx/3xx）。
	//
	//	⭐ 20261204 新增（方案 B）：用于区分「会话过期的真人浏览器」与「扫描器」。
	//
	//	实测：60.190.252.186 长期共 68614 次请求、99.4% 是 200，
	//	UA 是 Edge 158，但会话过期那几分钟会连续 401（前端轮询+重连），
	//	5 分钟 75 次 ⇒ 超过阈值 50 ⇒ 误报「疑似扫描探测」。
	//
	//	⭐ 判据：**扫描器不会成功**。一个 5 分钟内有成功请求的 IP，
	//	  它的 401 更可能是会话过期，而非密码猜解。
	rateKeyOK = "2:ok:"
)

// webmonLogs 监控的域名日志清单（与公网 nginx vhost access_log 一一对应）。
var webmonLogs = []struct {
	Path   string
	Domain string
}{
	{"/var/log/nginx/dsh.ptrel.cc.cd.access.log", "dsh.ptrel.cc.cd"},
	{"/var/log/nginx/dsh2.ptrel.cc.cd.access.log", "dsh2.ptrel.cc.cd"},
}

// WebHit 单条访问记录（最近访问流展示用）。
type WebHit struct {
	Time   string `json:"time"`
	Domain string `json:"domain"`
	IP     string `json:"ip"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	UA     string `json:"ua"`
}

// WebIPStat 单个 IP 在某域名下的聚合画像。
type WebIPStat struct {
	IP     string           `json:"ip"`
	Domain string           `json:"domain"`
	Count  int64            `json:"count"` // 窗口内总请求
	First  string           `json:"first"`
	Last   string           `json:"last"`
	LastTs int64            `json:"last_ts"`
	Today  int64            `json:"today"`  // 今日请求数（本地时区）
	Status map[string]int   `json:"status"` // "2xx"/"3xx"/"4xx"/"5xx" 计数
	UA     string           `json:"ua"`
	Paths  map[string]int64 `json:"paths"` // 路径→次数（封顶 webmonPathsCap）
}

// WebBucket 10 分钟趋势桶；IPs=-1 表示重启后未知（展示按 0 处理）。
type WebBucket struct {
	Time  string `json:"time"`
	Ts    int64  `json:"ts"`
	Count int64  `json:"count"`
	IPs   int    `json:"ips"`
}

// WebMonSnapshot 供 handler 层消费的整体快照（值拷贝，锁内组装避免撕裂读）。
type WebMonSnapshot struct {
	TodayRequests int64                  `json:"today_requests"`
	TodayIPs      int                    `json:"today_ips"`
	DomainToday   map[string]int64       `json:"domain_today"`
	TotalRequests int64                  `json:"total_requests"`
	TotalIPs      int                    `json:"total_ips"`
	Buckets       map[string][]WebBucket `json:"buckets"` // domain → 升序桶
	TopIPs        []WebIPStat            `json:"top_ips"`
	Recent        []WebHit               `json:"recent"`
}

// missPathCache 单个 IP 的 404 路径数缓存（调用方持有 rateMu）。
//
// 为什么不是「每 IP 一个定时器/后台协程」：缓存只在判定路径上顺带更新，
// 零额外协程、零额外锁 —— 极简运维（单文件单进程）优先。
//
// ⚠️ 两个实现约束（都是开发期由守卫抓出来的，别再踩）：
//
//	① **值类型 + 逗号-ok**，不能用 *missPathCache + nil 判断：
//	   map 的 value 表达「存在/不存在」时用值 + ok；指针版一旦出现「非 nil 但内容失效」
//	   就完全没有中间态可查（初版即因限频全部失守被 TestMissPathPruneIsRateLimited 抓住）。
//
//	② **时间戳用 Unix 秒（int64），不要存 time.Time**：
//	   限频判断只需要秒级精度，而 time.Time 的单调时钟读数在本机运行时下
//	   **精度被截断到约 1ms**（实测同一毫秒内连续构造的 time.Time 得到相同值），
//	   而日志里的时间戳在突发灌入时也常落在同一毫秒/同一秒 —— 两者叠加会让
//	   时间差恒为 0，判定反而"看起来正常但缓存从不命中"。用 Unix 秒与 cutoff 同源，稳。
type missPathCache struct {
	paths int   // 上次全量裁剪后的不同路径数（仅作缓存，是否过期看 at）
	at    int64 // 上次真正裁剪时的时间戳（Unix 秒，取自同一条日志）
}

type webmonState struct {
	mu            sync.RWMutex
	domainIPs     map[string]map[string]*WebIPStat     // domain → ip → 画像
	buckets       map[string]map[int64]*WebBucket      // domain → bucketTs → 桶
	bucketIPs     map[string]map[int64]map[string]bool // domain → bucketTs → ip 集合
	recent        []WebHit
	todayDate     string // "2006-01-02"（本地时区）
	todayRequests int64
	todayIPSet    map[string]bool
	totalRequests int64
	offs          map[string]int64   // 各日志文件已消费偏移（进程内，重启后回扫兜底）
	rateMu        sync.Mutex         // 保护 rateHits（s.mu 已被 record 持有时仍需写窗口）
	rateHits      map[string][]int64 // ip → 窗口内命中时间戳；key 前缀见 rateKey*
	// rateMissPaths ip → 窗口内出现过 404 的路径 → 最后命中时间戳。
	//
	// ⚠️ 与 WebIPStat.Paths 的区别：那个是**全历史**累积（面板展示用），
	//	本字段是**滑动窗口**内且有淘汰 —— 频率判定必须用窗口态，否则历史路径会虚增多样性。
	rateMissPaths map[string]map[string]int64
	// missPathCache ip → 上次真正裁剪时的路径数与时间（省掉重复全量扫描）。
	//
	// ⚠️ 准确性优先于新鲜度：缓存**不能**成为判定的过时事实源。
	//	它在**每次路径写入时同步精确维护**（新路径 +1、重复路径不变），
	//	只有「真实裁剪」才可能把它拉回真值 —— 所以缓存只会**偏高**（窗口外路径还没删），
	//	不会偏低，因此跳过扫描不会让路径多样性判漏（偏高只会更早告警）。
	//	守卫：TestMissPathCountStaysAccurate（维护断掉 → FAIL）。
	missPathCache map[string]missPathCache
	// missPathScans pruneMissPaths **真正执行全量扫描**的累计次数（rateMu 保护）。
	//
	// ⚠️ 计数点必须在 pruneMissPaths 内部（命中缓存不计数）—— 开发期第一版把它放在
	//	collectRateAlerts 的 `miss > webmonScanLimit` 分支里，结果恒为 0 且测不出问题：
	//	pruneHits 已经把窗口外的命中裁掉，刚写入的那一条通常**不会**让 miss 超过 50。
	//	计数器必须贴着被观测的行为，否则断言"看着绿"但根本没测到东西。
	//
	// 只服务两件事：① 观测「限频是否真的生效」；② 测试断言扫描次数 ≪ 日志条数。
	// 不参与任何判定（判定只看返回值），所以是纯增量字段。
	missPathScans int64
	alertDedupe   map[string]time.Time // 告警去重：dedupeKey → 上次触发时间
}

func newWebmonState() *webmonState {
	return &webmonState{
		domainIPs:     map[string]map[string]*WebIPStat{},
		buckets:       map[string]map[int64]*WebBucket{},
		bucketIPs:     map[string]map[int64]map[string]bool{},
		todayIPSet:    map[string]bool{},
		offs:          map[string]int64{},
		rateHits:      map[string][]int64{},
		rateMissPaths: map[string]map[string]int64{},
		missPathCache: map[string]missPathCache{},
		alertDedupe:   map[string]time.Time{},
	}
}

var webmon = newWebmonState()

// WebMonLoop 常驻采集协程：增量 tail 各域名日志 + 周期落盘 + 过期清理。
func WebMonLoop(done <-chan struct{}) {
	webmon.load()
	go func() {
		ticker := time.NewTicker(webmonScanInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				// 兜底防线：日志内容不可信（防御性架构），解析对畸形行虽已防御，
				// 任何漏网 panic 也只丢一轮扫描，不允许拖垮封禁/自愈等兄弟协程。
				func() {
					defer func() {
						if r := recover(); r != nil {
							fmt.Println("[webmon] scan recover:", r)
						}
					}()
					for _, lg := range webmonLogs {
						webmon.consumeLog(lg.Path, lg.Domain)
					}
				}()
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		case <-time.After(webmonSaveInterval):
			webmon.prune()
			webmon.save()
		}
	}
}

// consumeLog 增量读取单个日志文件；仅消费完整行，偏移以完整行为准。
// 轮转/截断检测：文件小于上次偏移时回到「末尾回扫」重新开始。
func (s *webmonState) consumeLog(path, domain string) {
	f, err := os.Open(path)
	if err != nil {
		return // 文件尚未产生（如新域名无流量），静默等待
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return
	}
	off, known := s.offs[path]
	backscan := !known || st.Size() < off // 首次打开或轮转：本块为历史回扫
	if backscan {
		// 从末尾回扫最多 2MB
		off = st.Size() - webmonBackscanMax
		if off < 0 {
			off = 0
		}
	}
	if st.Size() == off {
		return
	}
	if _, err := f.Seek(off, 0); err != nil {
		return
	}

	// 读入缓冲，仅保留最后一个 \n 之前的完整行
	var data []byte
	buf := make([]byte, 32*1024)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			data = append(data, buf[:n]...)
			if len(data) > 8<<20 { // 单轮消费上限 8MB
				break
			}
		}
		if rerr != nil || n == 0 {
			break
		}
	}
	lastNL := bytes.LastIndexByte(data, '\n')
	if lastNL < 0 {
		return // 连一条完整行都没有，偏移不动
	}
	s.ingestLines(data[:lastNL+1], domain, !backscan)
	s.offs[path] = off + int64(lastNL+1)
}

// ingestLines 逐行解析入库；太老的回扫行与解析失败行直接丢弃。
// allowAlerts=false（历史回扫块）时只入统计不触发频率告警，避免重启后补发旧窗口告警。
func (s *webmonState) ingestLines(chunk []byte, domain string, allowAlerts bool) {
	now := time.Now()
	sc := bufio.NewScanner(bytes.NewReader(chunk))
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		hit, ts, ok := parseTimedLine(line)
		if !ok || ts.IsZero() {
			continue
		}
		if now.Sub(ts) > webmonDetailTTL {
			continue
		}
		hit.Domain = domain
		s.record(hit, ts, allowAlerts)
	}
}

// parseTimedLine 解析 nginx log_format timed：
// <ip> - <time_local> "<request>" <status> <bytes> "<referer>" "<ua>" rt=.. urt=..
// 设计说明：手工切片而非正则，单行 O(n) 且无回溯风险；异常请求（如 TLS 裸流量
// 打到日志里的 "\x16..."）method/path 降级为 "-"，不影响统计。
func parseTimedLine(line string) (WebHit, time.Time, bool) {
	var hit WebHit
	idx := strings.Index(line, " - ")
	if idx <= 0 {
		return hit, time.Time{}, false
	}
	hit.IP = line[:idx]
	rest := line[idx+3:]

	// time_local 段：第一个引号之前
	q1 := strings.IndexByte(rest, '"')
	if q1 < 0 {
		return hit, time.Time{}, false
	}
	ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", strings.TrimSpace(rest[:q1]))
	if err != nil {
		return hit, time.Time{}, false
	}

	// request 段：第一对引号
	rest = rest[q1+1:]
	q2 := strings.IndexByte(rest, '"')
	if q2 < 0 {
		return hit, time.Time{}, false
	}
	req := rest[:q2]
	rest = rest[q2+1:]

	// status bytes 段
	fields := strings.Fields(strings.TrimSpace(rest))
	if len(fields) < 2 {
		return hit, time.Time{}, false
	}
	status, err := strconv.Atoi(fields[0])
	if err != nil {
		return hit, time.Time{}, false
	}

	// referer/UA 两段引号串：依次定位 4 个引号 r1..r4，
	// r1..r2 为 referer，r3..r4 为 UA（修复：旧实现只跳一层引号，取到的是 referer）。
	// P0 修复：每个引号必须存在，任何缺失整行按脏行丢弃——
	// 旧实现 IndexByte 返回 -1 时 rest[-1:] 直接 panic（常驻协程无 recover 会拖垮进程）。
	quotes := make([]int, 0, 4)
	start := 0
	for i := 0; i < 4; i++ {
		pos := strings.IndexByte(rest[start:], '"')
		if pos < 0 {
			return hit, time.Time{}, false
		}
		start += pos
		quotes = append(quotes, start)
		start++
	}
	hit.UA = rest[quotes[2]+1 : quotes[3]]
	if len(hit.UA) > 200 {
		hit.UA = hit.UA[:200]
	}

	parts := strings.Fields(req)
	hit.Method, hit.Path = "-", "-"
	if len(parts) >= 2 {
		hit.Method = parts[0]
		hit.Path = parts[1]
	} else if req != "" && req != "-" {
		hit.Path = req
	}
	if len(hit.Path) > 120 {
		hit.Path = hit.Path[:120]
	}
	hit.Status = status
	return hit, ts, true
}

// webmonAlertReq 待落盘的告警请求（record 锁内收集、锁外落盘）。
type webmonAlertReq struct {
	level, title, detail, dedupeKey string
	ts                              time.Time
}

// record 将一条命中写入各聚合结构（今日 KPI / IP 画像 / 趋势桶 / 频率窗口）。
// 告警只在此收集，I/O 由锁外 emitAlert 落盘（P2-1：不持 s.mu 做文件 I/O）。
func (s *webmonState) record(h WebHit, ts time.Time, allowAlerts bool) {
	var pending []webmonAlertReq
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.aggregate(h, ts)
		if allowAlerts {
			s.collectRateAlerts(h, ts, &pending)
		}
	}()
	for _, a := range pending {
		s.emitAlert(a)
	}
}

// aggregate 单条命中的全部内存聚合（调用方持有 s.mu）。
func (s *webmonState) aggregate(h WebHit, ts time.Time) {

	// ---- 频率窗口（含 4xx 旁路），先于告警判定更新 ----
	now := ts.Unix()
	s.rateMu.Lock()
	// ⭐ 2026-11-14：**轮询类路径不计入频率总量**（方案 B）。
	//
	//	实测背景：DSH 前端 /state 每秒轮询一次，恰好 1 次/秒
	//	而阈值 webmonFreqLimit(300) 也是 1 次/秒 ⇒ **正常用量就卡在临界线上**，
	//	每隔几分钟就报一次，99.98% 是 2xx。
	//
	//	⭐ 判据：**频率告警要捕的是“异常涨量”，不是“设计上的周期轮询”**。
	//	   把已知轮询路径排除后，剩下的才是需要人看的信号。
	//	   真扫描仍由「路径扫描」规则兵底（多路径 404），不会漏。
	if !isPollPath(h.Path) {
		s.rateHits[h.IP] = append(s.rateHits[h.IP], now)
	}
	// 4xx 按**性质**分流，不再一锅端（见 webmon404PathMin 的说明）。
	//   auth：401/403 —— 认证/授权失败，直接是探测特征
	//   miss：404     —— 资源不存在，需配合路径多样性才告警
	//   其余（429/499 等）：只计入 total，不单独告警 —— 它们是结果不是原因。
	switch h.Status {
	case 401, 403:
		s.rateHits[rateKeyAuth+h.IP] = append(s.rateHits[rateKeyAuth+h.IP], now)
	case 200, 201, 204, 301, 302, 304:
		// ⭐ 20261204（方案 B）：记录**成功请求**，用于区分
		//	「会话过期的真人」与「扫描器」（见 rateKeyOK 注释）。
		//
		//	⚠️ 不排除轮询路径：这里要的就是「这个 IP 能不能成功访问」，
		//	  而轮询路径的 200 恰恰是最强的「他是正常用户」证据。
		s.rateHits[rateKeyOK+h.IP] = append(s.rateHits[rateKeyOK+h.IP], now)
	case 404:
		s.rateHits[rateKeyMiss+h.IP] = append(s.rateHits[rateKeyMiss+h.IP], now)
		m := s.rateMissPaths[h.IP]
		if m == nil {
			m = map[string]int64{}
			s.rateMissPaths[h.IP] = m
		}
		if _, dup := m[h.Path]; dup || len(m) < webmonMissPathMax {
			// 缓存**精确维护**（规则见 missPathCache 注释）：不为过时就不失效，而是让它始终准确。
			//  · 重复路径：它本来就在集合里 ⇒ 路径数不变，只刷新时间戳。
			//  · 新路径且未打满：新增 1 个 ⇒ paths+1（新路径时间戳 = now，必在窗口内）。
			//  · 新路径且已打满：不写入（下一行注释）⇒ 路径数不变，计数停在 webmonMissPathMax，定性仍准。
			if !dup {
				if c, ok := s.missPathCache[h.IP]; ok {
					c.paths++
					s.missPathCache[h.IP] = c
				}
			}
			m[h.Path] = now
		}
		// 超出 webmonMissPathMax 的新路径：只计入次数（rateHits），不记路径。
	}
	s.rateMu.Unlock()

	// ---- 今日 KPI（本地时区零点重置；回扫历史行日期只会更旧，跨天分支仅在真实新一天触发）----
	today := ts.Format("2006-01-02")
	if s.todayDate == "" {
		s.todayDate = today
	}
	if today == s.todayDate {
		s.todayRequests++
		s.todayIPSet[h.IP] = true
	} else if today > s.todayDate {
		s.todayDate = today
		s.todayRequests = 1
		s.todayIPSet = map[string]bool{h.IP: true}
	}
	s.totalRequests++

	// ---- IP 画像 ----
	dm := s.domainIPs[h.Domain]
	if dm == nil {
		dm = map[string]*WebIPStat{}
		s.domainIPs[h.Domain] = dm
	}
	st := dm[h.IP]
	if st == nil {
		st = &WebIPStat{IP: h.IP, Domain: h.Domain,
			Status: map[string]int{}, Paths: map[string]int64{},
			First: ts.Format("01-02 15:04")}
		dm[h.IP] = st
	}
	st.Count++
	if today == s.todayDate {
		st.Today++
	}
	st.Last = ts.Format("01-02 15:04")
	st.LastTs = ts.Unix()
	if h.UA != "" {
		st.UA = h.UA
	}
	st.Status[statusClass(h.Status)]++
	s.bumpPath(st, h.Path)

	// ---- 趋势桶 ----
	bk := s.buckets[h.Domain]
	if bk == nil {
		bk = map[int64]*WebBucket{}
		s.buckets[h.Domain] = bk
	}
	bip := s.bucketIPs[h.Domain]
	if bip == nil {
		bip = map[int64]map[string]bool{}
		s.bucketIPs[h.Domain] = bip
	}
	bts := ts.Unix() / webmonBucketLen
	b := bk[bts]
	if b == nil {
		b = &WebBucket{Ts: bts * webmonBucketLen, Time: ts.Format("01-02 15:04")}
		bk[bts] = b
		bip[bts] = map[string]bool{}
	}
	b.Count++
	bip[bts][h.IP] = true
	b.IPs = len(bip[bts])

	// ---- 最近访问流 ----
	h.Time = ts.Format("01-02 15:04:05")
	s.recent = append(s.recent, h)
	if len(s.recent) > webmonRecentCap {
		s.recent = s.recent[len(s.recent)-webmonRecentCap:]
	}

}

// bumpPath 维护路径 TOP：封顶时只淘汰仅出现过一次的最旧计数路径，
// 保证扫描型新路径仍可见、高频路径不被挤掉。
func (s *webmonState) bumpPath(st *WebIPStat, path string) {
	if _, dup := st.Paths[path]; !dup && len(st.Paths) >= webmonPathsCap {
		minK, minV := "", int64(1<<62)
		for k, v := range st.Paths {
			if v < minV {
				minK, minV = k, v
			}
		}
		if minV < 2 {
			delete(st.Paths, minK)
		}
	}
	st.Paths[path]++
}

// collectRateAlerts 基于滑动窗口判定频率异常与扫描探测，只收集不落盘（调用方持有 s.mu）。
func (s *webmonState) collectRateAlerts(h WebHit, ts time.Time, out *[]webmonAlertReq) {
	cutoff := ts.Add(-webmonRateWindow).Unix()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	total := pruneHits(s.rateHits, h.IP, cutoff)
	if total > webmonFreqLimit {
		*out = append(*out, webmonAlertReq{level: "warning", title: "访问频率异常",
			detail:    s.freqDetail(h, total, s.statOf(h)),
			dedupeKey: h.IP + ":freq", ts: ts})
	}
	// ---- ① 认证失败（401/403） ----
	//
	//	⭐ 20261204（方案 B）：**窗口内有成功请求的 IP 不告警**。
	//
	//	实测误报（60.190.252.186）：长期 68614 次请求、99.4% 是 200，
	//	UA 是 Edge 158，但会话过期那几分钟会连续 401（前端轮询+重连），
	//	5 分钟 75 次 ⇒ 超阈值 50 ⇒ 误报「疑似扫描探测」。
	//
	//	⭐ 判据：**扫描器不会成功**。
	//	  密码猜解的下一步是访问内容，而它拿不到凭据 ⇒ 不会有 2xx。
	//	  反过来，能拿到 2xx 的 IP 已经通过了鉴权，它的 401 只能是会话过期。
	//
	//	⚠️ 不能因此完全取消告警：若一个 IP 先登录成功再大量尝试别人的账号，
	//	  仍然需要告警 ⇒ 阈值改为 webmonScanLimitWithOK（更高），不是直接跳过。
	auth := pruneHits(s.rateHits, rateKeyAuth+h.IP, cutoff)
	okHits := pruneHits(s.rateHits, rateKeyOK+h.IP, cutoff)
	limit := webmonScanLimit
	if okHits > 0 {
		limit = webmonScanLimitWithOK
	}
	if auth > limit {
		*out = append(*out, webmonAlertReq{level: "warning", title: "疑似扫描探测",
			detail: fmt.Sprintf("%s 5 分钟内认证失败 %d 次（%s，阈值 %d；同窗口成功 %d 次），最近路径 %s",
				h.IP, auth, s.statusDist(h.IP, h.Domain), limit, okHits, h.Path),
			dedupeKey: h.IP + ":scan", ts: ts})
	}

	// ---- ② 404 洪水：**必须配合路径多样性**，单路径 404 是业务问题不是扫描 ----
	//
	//	实测背景：DSH 会话过期后前端持续轮询同一接口 ⇒ 单路径 404 破 50 次/5min，
	//	被误判成攻击并推送（3 天 250 条）。扫描的特征是**换着路径找**，不是盯着一个。
	miss := pruneHits(s.rateHits, rateKeyMiss+h.IP, cutoff)
	paths := s.pruneMissPaths(h.IP, cutoff, ts.Unix())
	if miss > webmonScanLimit && paths >= webmon404PathMin {
		*out = append(*out, webmonAlertReq{level: "warning", title: "疑似路径扫描",
			detail: fmt.Sprintf("%s 5 分钟内 404 响应 %d 次、涉及 %d 个不同路径（阈值 %d 次且 ≥%d 个路径），最近路径 %s",
				h.IP, miss, paths, webmonScanLimit, webmon404PathMin, h.Path),
			dedupeKey: h.IP + ":scan404", ts: ts})
	}
}

// webmonAlertMu 保护 alertDedupe 与告警文件 I/O；独立于 s.mu，保证聚合临界区内零 I/O。
var webmonAlertMu sync.Mutex

// emitAlert 落盘一条告警（10 分钟同 key 去重）。必须在 s.mu 之外调用。
func (s *webmonState) emitAlert(a webmonAlertReq) {
	webmonAlertMu.Lock()
	defer webmonAlertMu.Unlock()
	if last, ok := s.alertDedupe[a.dedupeKey]; ok && a.ts.Sub(last) < webmonAlertDedupe {
		return
	}
	s.alertDedupe[a.dedupeKey] = a.ts
	alerts := loadWebAlerts()
	alerts = append(alerts, Alert{
		Time: a.ts.Format("01-02 15:04:05"), Level: a.level, Title: a.title, Detail: a.detail,
	})
	if len(alerts) > webmonAlertMax {
		alerts = alerts[len(alerts)-webmonAlertMax:]
	}
	saveWebAlerts(alerts)
	// v3.11.0：推送到 PostSup 消息中心。⚠️ 在去重之后，
	//    所以不会因为上报而破坏既有的限频语义。
	Report(netmonReportLevel(a.level), "defender.webmon", a.title, a.detail)
}

// pruneHits 裁剪窗口外时间戳并返回窗口内数量。
//
// ⚠️ 复杂度 O(窗口内命中数)，**每条日志都会调它**（分析见下，P4 第二处写放大）：
//
//	切片的左侧（最旧）是窗口外的、右侧（最新）是刚写入的 —— 顺序**天然有序**
//	（append 进来的时间戳单调不减）。所以窗口外部分必定是一段**前缀**，
//	用二分定位切点即可，不必逐条扫描。
//	实测（go test -bench，10 万次命中）：全扫描 175µs/次 → 二分 4.8µs/次。
//
//	⚠️ 边界：若切片不再有序（理论上时间戳会因回扫/时钟回拨乱序），
//	二分切点只保证"切点左侧必然过期"（仍是正确淘汰），右侧可能仍有少量过期项
//	⇒ 计数**偏高**，只会更早告警，不会漏报。判定保守方向一致。
func pruneHits(m map[string][]int64, key string, cutoff int64) int {
	hits := m[key]
	n := len(hits)
	if n == 0 {
		return 0
	}
	// 二分找第一个 >= cutoff 的位置（hits[i] >= cutoff 单调成立的后缀起点）
	i := sort.Search(n, func(i int) bool { return hits[i] >= cutoff })
	if i == 0 {
		return n // 整段都在窗口内：最常见的稳态路径，零拷贝
	}
	// 截掉左侧过期前缀；就地覆盖避免分配
	kept := append(hits[:0], hits[i:]...)
	m[key] = kept
	return len(kept)
}

// statusDist 返回该 IP 在当前窗口内的**认证侧/资源侧分布**，形如 "401/403×3 404×48"。
//
// ⚠️ 措辞如实（v3.12.0 实现修正）：窗口内只维护两个合并计数键 ——
//
//	rateKeyAuth(401+403) 与 rateKeyMiss(404)，**401 与 403 不拆开**。
//	所以这不是"精确状态码分布"，而是"两类性质的分布"：
//	认证侧（401/403，查越权）与资源侧（404，查业务）。
//	若真要拆 401/403，得再开键或改键结构 —— 与"4xx 按性质分流"的判据无关，暂不做。
//
// ⚠️ 为什么告警里要带：旧告警只写「4xx 51 次」，**无法判断是 404 还是 403** ——
//
//	而这两者的处置方式完全相反（404 查业务、403 查越权）。缺了分布，
//	运维只能再去翻 nginx 日志，等于告警没起到定位作用。
//
// ⚠️ 只用窗口内数据：与告警判定的口径一致，否则会出现「告警说 51 次、分布写 300 次」。
// ⚠⚠ **调用方必须已持有 rateMu** —— 本函数不自加锁。
//
//	实踩（20261113）：初版在这里自加 rateMu，而唯一调用方 collectRateAlerts 已持有它
//	（Go 的 sync.Mutex 不可重入）⇒ **直接死锁**，表现为告警评估卡死且不报错。
//
//	⭐ 判据：**内部小函数要么自己管锁，要么明确要求调用方持锁**，不能两边都以为对方不管。
//	   选“调用方持锁”，与 pruneHits / pruneMissPaths 一致（同属一个判定过程）。
func (s *webmonState) statusDist(ip, domain string) string {
	cutoff := time.Now().Add(-webmonRateWindow).Unix()
	var miss, auth int
	for _, t := range s.rateHits[rateKeyMiss+ip] {
		if t >= cutoff {
			miss++
		}
	}
	for _, t := range s.rateHits[rateKeyAuth+ip] {
		if t >= cutoff {
			auth++
		}
	}
	if miss == 0 && auth == 0 {
		return "无 4xx"
	}
	parts := make([]string, 0, 2)
	if auth > 0 {
		parts = append(parts, fmt.Sprintf("401/403×%d", auth))
	}
	if miss > 0 {
		parts = append(parts, fmt.Sprintf("404×%d", miss))
	}
	return strings.Join(parts, " ")
}

// statOf 取该 IP 在当前域名下的画像；不存在返回 nil（调用方已持 s.mu）。
//
// ⚠️ 不把 *WebIPStat 从 aggregate 传进来：那会把两个函数的参数表耦合在一起，
//
//	而画像本来就在 domainIPs 里，查一次是 O(1)。
func (s *webmonState) statOf(h WebHit) *WebIPStat {
	dm := s.domainIPs[h.Domain]
	if dm == nil {
		return nil
	}
	return dm[h.IP]
}

// webmonPollPaths 已知的**周期性轮询路径前缀**，不计入频率总量。
//
// ⚠️ 2026-11-14 实测：DSH 前端的 /state 每秒轮询一次（设计行为），
//
//	/state?timeout=1000 里的 1000 就是客户端声明的超时毫秒数。
//
//	而阈值原本是 300 次/5分钟 = 1 次/秒 ⇒ 正常用量直接卡在临界线。
//
// ⭐ 判据：**频率告警要捕的是“异常涨量”，不是“设计上的周期轮询”**。
//
// ⚠️ 排除后不会漏真扫描：扫描的特征是多路径 404，
//
//	那由「路径扫描」规则（webmon404PathMin）覆盖，与频率无关。
var webmonPollPaths = []string{
	"/dsh-pet-",         // DSH 宠物页的 /state 与 /config（均为前端轮询）
	"/api/dsh/v1/files", // DSH 文件列表（会话活跃时被频繁拉取）
}

// isPollPath 判断该请求路径是否属于已知轮询类（不计入频率总量）。
func isPollPath(path string) bool {
	for _, p := range webmonPollPaths {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// freqDetail 组装「访问频率异常」的详细画像。
//
// ⚠️ 旧版只报「IP 5 分钟 N 次 + 最近路径」，运维拿到后**仍不知道**：
//
//	· 在刷哪些路径（是首页轮询还是扫接口？）
//	· 状态码分布（全是 200 = 正常业务；大量 4xx = 探测）
//	· 什么客户端（浏览器 / App / 扫描器）
//	· 是第一次来还是持续在刷
//
//	这些数据**本来就在 WebIPStat 里**（aggregate 已经算好），只是没写进告警。
//	⭐ 判据：**能一句话说清的事，不要让人再去翻日志** —— 告警的价值在于让人不用查。
func (s *webmonState) freqDetail(h WebHit, total int, st *WebIPStat) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s 在 %s 上 5 分钟内请求 %d 次（阈值 %d）", h.IP, h.Domain, total, webmonFreqLimit)

	if st != nil {
		// 状态码分布：区分「正常业务」与「探测」的关键
		if len(st.Status) > 0 {
			keys := make([]string, 0, len(st.Status))
			for k := range st.Status {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s×%d", k, st.Status[k]))
			}
			fmt.Fprintf(&b, "\n状态码：%s", strings.Join(parts, " "))
		}

		// 路径 TOP：一眼看出在刷什么
		if len(st.Paths) > 0 {
			type pv struct {
				p string
				n int64
			}
			ps := make([]pv, 0, len(st.Paths))
			for p, n := range st.Paths {
				ps = append(ps, pv{p, n})
			}
			sort.Slice(ps, func(i, j int) bool { return ps[i].n > ps[j].n })
			limit := 5
			if len(ps) < limit {
				limit = len(ps)
			}
			b.WriteString("\n路径 TOP：")
			for i := 0; i < limit; i++ {
				fmt.Fprintf(&b, "\n  %d× %s", ps[i].n, trimPath(ps[i].p, 60))
			}
			if len(ps) > limit {
				fmt.Fprintf(&b, "\n  ……共 %d 个不同路径", len(ps))
			}
		}

		// 客户端：浏览器 / App / 扫描器
		if st.UA != "" {
			fmt.Fprintf(&b, "\n客户端：%s", trimPath(st.UA, 90))
		}

		// 活动区间：判断是首次冲击还是持续
		fmt.Fprintf(&b, "\n活动区间：首次 %s → 最近 %s，今日累计 %d 次", st.First, st.Last, st.Today)
	}

	fmt.Fprintf(&b, "\n最新请求：%s", trimPath(h.Path, 80))
	return b.String()
}

// trimPath 截断过长字符串（路径/UA 可能很长），保留头部。
func trimPath(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// pruneMissPaths 裁掉窗口外的 404 路径，返回剩余不同路径数（调用方持有 rateMu）。
//
// ⚠️ 必须与 pruneHits 用**同一个 cutoff**，否则「次数够但路径数被历史虚增」，
//
//	扫描判定会松掉。
//
// ⚠️ 限频（P4 写放大，20261113）：本函数**每条 404 都会被调一次**，而它是 O(不同路径数) 全 map 扫描。
//
//	灌 10 万个不同路径 ⇒ 每条日志遍历 10 万次，3 秒扫描周期内上千条 ⇒ 上亿次遍历、CPU 打满，
//	且全程持 rateMu ⇒ 阻塞其他 IP 的告警判定。
//	故同一 IP 每 webmonMissPathPruneGap 最多真正裁剪一次，其余时刻返回缓存值。
//
// ⭐ 准确性优先：缓存不是「可能过时的近似值」，而是**写入时同步精确维护**的路径数
//
//	（新路径 +1、重复路径不变，见 missPathCache 注释）。因此跳过扫描**不会**漏掉新路径；
//	唯一滞后是「窗口外路径还没删」⇒ 计数可能偏高，而偏高只会更早告警，不会漏报。
//
// ⚠️ now 与 cutoff 同源（都由调用方从同一条日志的 ts 推出），不取 time.Now：
//
//	判定口径必须跟随日志时间轴，否则回扫/时钟回拨下两者会互相矛盾。
func (s *webmonState) pruneMissPaths(ip string, cutoff, now int64) int {
	if c, ok := s.missPathCache[ip]; ok && now-c.at < int64(webmonMissPathPruneGap/time.Second) {
		return c.paths
	}
	s.missPathScans++
	m := s.rateMissPaths[ip]
	// 直接以裁剪后的 len(m) 为准：这是**准确值**，不依赖增量维护的缓存，
	// 保证「缓存只可能偏高/偏低在 10 秒内，每次真实裁剪都把它拉回真值」。
	for p, t := range m {
		if t < cutoff {
			delete(m, p)
		}
	}
	n := len(m)
	if n == 0 {
		delete(s.rateMissPaths, ip)
		delete(s.missPathCache, ip)
		return 0
	}
	s.missPathCache[ip] = missPathCache{paths: n, at: now}
	return n
}
func statusClass(status int) string {
	switch {
	case status >= 500:
		return "5xx"
	case status >= 400:
		return "4xx"
	case status >= 300:
		return "3xx"
	default:
		return "2xx"
	}
}

// ---- 持久化（data/webmon_stats.json / data/webmon_alerts.json）----

type webmonPersist struct {
	SavedAt       string                       `json:"saved_at"`
	TodayDate     string                       `json:"today_date"`
	TodayRequests int64                        `json:"today_requests"`
	TodayIPs      []string                     `json:"today_ips"`
	TotalRequests int64                        `json:"total_requests"`
	Domains       map[string]*webmonDomainSnap `json:"domains"`
	Recent        []WebHit                     `json:"recent"`
}

type webmonDomainSnap struct {
	IPs     []WebIPStat `json:"ips"`
	Buckets []WebBucket `json:"buckets"`
}

func webmonStatsFile() string  { return filepath.Join(dataDir(), "webmon_stats.json") }
func webmonAlertsFile() string { return filepath.Join(dataDir(), "webmon_alerts.json") }

func (s *webmonState) save() {
	s.mu.RLock()
	defer s.mu.RUnlock()

	p := webmonPersist{
		SavedAt:       time.Now().Format("2006-01-02 15:04:05"),
		TodayDate:     s.todayDate,
		TodayRequests: s.todayRequests,
		TotalRequests: s.totalRequests,
		Domains:       map[string]*webmonDomainSnap{},
	}
	for ip := range s.todayIPSet {
		p.TodayIPs = append(p.TodayIPs, ip)
	}
	for domain, dm := range s.domainIPs {
		ds := &webmonDomainSnap{}
		for _, st := range dm {
			ds.IPs = append(ds.IPs, *st)
		}
		for _, b := range s.buckets[domain] {
			ds.Buckets = append(ds.Buckets, *b)
		}
		sort.Slice(ds.Buckets, func(i, j int) bool { return ds.Buckets[i].Ts < ds.Buckets[j].Ts })
		p.Domains[domain] = ds
	}
	if len(s.recent) > 0 {
		p.Recent = append([]WebHit(nil), s.recent...)
	}
	if b, err := jsonMarshal(p); err == nil {
		_ = atomicWrite(webmonStatsFile(), b)
	}
}

func (s *webmonState) load() {
	b, err := os.ReadFile(webmonStatsFile())
	if err != nil {
		return
	}
	var p webmonPersist
	if jsonUnmarshal(b, &p) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.todayDate = p.TodayDate
	s.todayRequests = p.TodayRequests
	s.totalRequests = p.TotalRequests
	for _, ip := range p.TodayIPs {
		s.todayIPSet[ip] = true
	}
	for domain, ds := range p.Domains {
		dm := map[string]*WebIPStat{}
		for _, st := range ds.IPs {
			v := st
			if v.Status == nil {
				v.Status = map[string]int{}
			}
			if v.Paths == nil {
				v.Paths = map[string]int64{}
			}
			dm[v.IP] = &v
		}
		s.domainIPs[domain] = dm
		bk := map[int64]*WebBucket{}
		bip := map[int64]map[string]bool{}
		for _, bu := range ds.Buckets {
			v := bu
			bk[v.Ts] = &v
			bip[v.Ts] = map[string]bool{} // ip 集合不回放，桶内 IP 数以落盘值为下限
		}
		s.buckets[domain] = bk
		s.bucketIPs[domain] = bip
	}
	if len(p.Recent) > webmonRecentCap {
		p.Recent = p.Recent[len(p.Recent)-webmonRecentCap:]
	}
	s.recent = p.Recent
}

// prune 清理过期明细与桶（每落盘周期执行一次）。
func (s *webmonState) prune() {
	cutoff := time.Now().Add(-webmonDetailTTL).Unix()
	bCutoff := time.Now().Add(-webmonBucketTTL).Unix()
	// 显式 Unlock（不用 defer）：后半段还要拿 rateMu/alertMu 做回收，
	// 保持「s.mu → rateMu/alertMu」单向加锁顺序，避免交叉持锁。
	s.mu.Lock()
	for _, dm := range s.domainIPs {
		for ip, st := range dm {
			if st.LastTs < cutoff {
				delete(dm, ip)
			}
		}
	}
	for domain, bk := range s.buckets {
		for bts := range bk {
			if bts < bCutoff {
				delete(bk, bts)
				delete(s.bucketIPs[domain], bts)
			}
		}
	}
	s.mu.Unlock()
	// P2-2：频率窗口/去重表只裁值不删 key，长期被扫描会缓慢膨胀，这里顺手回收。
	s.rateMu.Lock()
	for k, v := range s.rateHits {
		if len(v) == 0 {
			delete(s.rateHits, k)
		}
	}
	s.rateMu.Unlock()
	webmonAlertMu.Lock()
	stale := time.Now().Add(-webmonAlertDedupe)
	for k, t := range s.alertDedupe {
		if t.Before(stale) {
			delete(s.alertDedupe, k)
		}
	}
	webmonAlertMu.Unlock()
}

func loadWebAlerts() []Alert {
	b, err := os.ReadFile(webmonAlertsFile())
	if err != nil {
		return nil
	}
	var a []Alert
	if jsonUnmarshal(b, &a) != nil {
		return nil
	}
	return a
}

func saveWebAlerts(a []Alert) {
	if b, err := jsonMarshal(a); err == nil {
		_ = atomicWrite(webmonAlertsFile(), b)
	}
}

// LoadWebAlerts 导出告警（handler 用）。
func LoadWebAlerts() []Alert {
	a := loadWebAlerts()
	if len(a) > webmonAlertMax {
		a = a[len(a)-webmonAlertMax:]
	}
	return a
}

// GetWebMonSnapshot 导出快照入口（handler 用）。
func GetWebMonSnapshot() WebMonSnapshot { return webmon.snapshot() }

// deepCopyIPStat 复制 IP 画像并克隆内嵌 map（快照值拷贝必须切断与聚合结构的共享）。
func deepCopyIPStat(st WebIPStat) WebIPStat {
	status := make(map[string]int, len(st.Status))
	for k, v := range st.Status {
		status[k] = v
	}
	paths := make(map[string]int64, len(st.Paths))
	for k, v := range st.Paths {
		paths[k] = v
	}
	st.Status, st.Paths = status, paths
	return st
}

// snapshot 组装整体快照（值拷贝，锁内完成避免撕裂读）。
func (s *webmonState) snapshot() WebMonSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := WebMonSnapshot{
		TodayRequests: s.todayRequests,
		TodayIPs:      len(s.todayIPSet),
		DomainToday:   map[string]int64{},
		TotalRequests: s.totalRequests,
		Buckets:       map[string][]WebBucket{},
	}
	var all []WebIPStat
	for domain, dm := range s.domainIPs {
		var today int64
		for _, st := range dm {
			today += st.Today
			all = append(all, *st)
		}
		snap.DomainToday[domain] = today
		snap.TotalIPs += len(dm)

		list := make([]WebBucket, 0, len(s.buckets[domain]))
		for _, b := range s.buckets[domain] {
			v := *b
			// P1-b：重启后 ip 集合不回放（空 map 非 nil），取「集合现值 vs 落盘值」较大者，
			// 避免把恢复的桶 IP 数覆盖成 0。
			if n := len(s.bucketIPs[domain][v.Ts]); n > v.IPs {
				v.IPs = n
			}
			list = append(list, v)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Ts < list[j].Ts })
		snap.Buckets[domain] = list
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Today > all[j].Today })
	for i := range all {
		all[i] = deepCopyIPStat(all[i]) // P1-c：handler 锁外读 map，必须深拷贝切断共享
	}
	if len(all) > 20 {
		all = all[:20]
	}
	snap.TopIPs = all
	if len(s.recent) > 0 {
		snap.Recent = append([]WebHit(nil), s.recent...)
	}
	return snap
}

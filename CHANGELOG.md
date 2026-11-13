# Changelog

本项目版本号唯一手工入口：`capsule.toml` 的 `version`（构建期经 ldflags 注入 `main.version`）。

## v3.13.0 — 2026-11-13

新增**周期心跳上报**，修复「来源已失联」误报。

> 现象：2026-11-13 单日产生 16 次「来源 阿里云中转机 已失联」+ 16 次「已恢复上报」。
> 而中转机本身完全正常（HTTPS 200、端口全通、data 目录仍在写）。

根因：本模块只在**事件发生时**才调 `Report()`，
而 PostSup 的 `CheckSilence` 判据是「30 分钟无**任何上报** ⇒ 判失联」。
两者组合的结果是：**只要 30 分钟内没有新事件（即一切正常），就必然产生一次误报**。

⭐ 判据：**「没上报」与「没出问题」是两件事**。
现有协议用"有没有消息"反推"还活着吗"——只要"一切正常"就一字不发，永远分不开。
心跳把"我还在"变成一个主动事件。

改动：
- `reporter.go` 新增 `StartHeartbeat()` + `reportHeartbeatInterval = 10min`
- 心跳用 `info` 级 + 独立 kind `remote.defender.heartbeat`（不占告警位）
- 余量 3 倍：PostSup 阈值 30min，允许连丢 2 次心跳仍不误报
- `main.go` 启动序列接入

守卫：
- `TestHeartbeatIntervalLeavesMargin`：心跳间隔必须有 ≥2 倍余量
- `TestHeartbeatUsesInfoLevel`：心跳必须是 info 级（warn/err 会占告警位）

> 同类问题已在 `napcat-guard` 上出现过（同日修复）：
> 只在事件时上报 ⇒ 稳定在线超 30 分钟必然误报。两处修法一致。
## v3.12.0 — 2026-11-13

修复「访问频率异常」告警 3 天 250 条全部来自同一出口 IP 的误报：DSH 前端会话过期后持续
轮询已被当成扫描。根因是 4xx 被一锅端，频率判据不区分「业务侧 404」与「认证侧 401/403」。

> 现象：3 天 250 条「访问频率异常」，全部来自同一 DSH 出口 IP，路径集中在
> `/dsh-pet-*/state`、`/api/dsh/v1/files` —— 是前端轮询，不是攻击。
> 代价：真实安全告警被淹没（与 v3.11.0「不可行动的信息不该占用告警位」同一条判据）。

### 修复 — 4xx 按性质分流（`internal/service/webmon_loop.go`）

| 键前缀 | 覆盖状态码 | 告警规则 |
|---|---|---|
| `rateKeyAuth` = `4:auth:` | 401 / 403 | 5 分钟 > 50 次 → **疑似扫描探测**（无需路径多样性）|
| `rateKeyMiss` = `4:miss:` | 404 | 5 分钟 > 50 次 **且** 不同路径 ≥ `webmon404PathMin`(=20) → **疑似路径扫描** |
| —（不单独计） | 其余 4xx（429/499…）| 只计入总量，不单独告警 —— 它们是结果不是原因 |

⭐ 判据：**单路径高频 404 = 业务逻辑问题（会话过期后轮询旧 sessionId）；多路径 404 = 扫描。**
不做「404 干脆不告警」，否则真扫描就没人管；用路径多样性把它和认证失败区分开。

### 新增

- `rateMissPaths`（ip → 窗口内 404 路径 → 最后命中时间戳）+ `pruneMissPaths`：**滑动窗口**的
  路径集合。⚠️ 不复用 `WebIPStat.Paths` —— 那个是**全历史**累积（面板展示用），
  拿来判窗口会因历史路径虚增多样性，使判定退化回旧行为。
- `statusDist(ip, domain)`：把窗口内状态码分布写进告警 detail（形如 `404×48 401/403×3`）。
  旧告警只写「4xx 51 次」，运维无法区分 404（查业务）与 403（查越权），等于没定位信息。
- 两条独立告警与独立 `dedupeKey`：`<ip>:scan`（auth）/ `<ip>:scan404`（miss）。

### 实现修正 — 限流与上限保护（修 P4 写放大）

`collectRateAlerts` **每处理一条 nginx 日志就被调一次**，404 分支的 `pruneMissPaths`
是 O(不同路径数) 的全 map 扫描，且全程持 `rateMu`。灌 10 万个不同路径的 404
⇒ 每条日志遍历 10 万次 ⇒ 3 秒扫描周期内上亿次遍历、CPU 打满，并阻塞其他 IP 的告警判定。

| 位置 | 修正 | 效果（benchmark，稳态单条 404 耗时） |
|---|---|---|
| `pruneMissPaths` | **限频**：同一 IP 每 `webmonMissPathPruneGap`(10s) 最多真正裁剪一次，其余返回缓存 | 10 万路径：869µs → 2.6µs |
| `aggregate` 404 分支 | **硬上限** `webmonMissPathMax`(200)：超出的新路径只计次数不记路径 | 内存不再随路径数增长；200 ≫ `webmon404PathMin`(20)，判定不受影响 |
| `pruneHits` | **二分替代逐条扫描**（时间戳天然有序，过期部分必是前缀） | 同一次 profile 显示它占 63% CPU：175µs → 2.5µs |

> ⭐ 准确性优先：缓存**写入时同步精确维护**（新路径 +1、重复路径不变），
> 因此跳过扫描**不会漏掉新路径**；唯一滞后是「窗口外路径还没删」⇒ 计数偏高 ⇒ 更早告警，不会漏报。
> ⚠️ 反例（初版，已被守卫否掉）：写入时删缓存 ⇒ 攻击场景下每条新路径都让缓存失效，
> 限频形同虚设（5000 条 → 4950 次全量扫描）。

`statusDist` 注释措辞改为**认证侧/资源侧分布**（如实描述：窗口内只维护 401+403 合并键，
**不拆** `rateKeyAuth`）。auth 告警 detail **未加路径数** —— 给 401/403 也记路径会重新引入
写放大，而认证失败本身即判据（由 M5 守卫），路径数对判定与定位都无增量信息。

新增守卫 `internal/service/webmon_p4_guard_test.go`（6 个用例 + 4 项注入验证）：

| # | 注入 | 期望 | 实测 |
|---|---|---|---|
| M8 | 去掉 `pruneMissPaths` 限频 | `TestMissPathPruneIsRateLimited` FAIL | scans=5000（应 0） |
| M9 | 去掉缓存计数维护 | `TestMissPathCountStaysAccurate` FAIL | 判定只看到 1 个路径（实际 28） |
| M10 | 去掉 200 路径上限 | `TestRateMissPathsCapped` FAIL | 记录 100000 个（应 200） |
| M11 | `pruneHits` 退回逐条扫描 | `TestRecord404StaysFastWithManyPaths` FAIL | 10 万路径 186µs（应 ≈2.6µs） |

`go test ./... -count=1` 全绿（internal/service 65.4s）。

### ⚠️ 锁约定（事故记录，勿改）

`statusDist` / `pruneMissPaths` **不自加锁**，调用方 `collectRateAlerts` 已持有 `rateMu`。
初版在 `statusDist` 内自加 `rateMu`（`sync.Mutex` 不可重入）→ **直接死锁**，表现为告警评估
卡死且不报错。已由变异测试 M7（加回自加锁 → `go test -timeout 30s` 超时）守卫。

### 测试 — `internal/service/webmon_ratelimit_test.go`

四个守卫 + **7 项注入验证**（逐项确认 FAIL 后还原 PASS）：

| # | 注入 | 期望 |
|---|---|---|
| M1 | 404 也按 ≥400 全计（回到旧的 4xx 一锅端）| `TestSinglePath404DoesNotAlert` FAIL |
| M2 | 去掉路径多样性条件 | `TestSinglePath404DoesNotAlert` FAIL |
| M3 | `webmon404PathMin` 改 1 | `TestSinglePath404DoesNotAlert` FAIL |
| M4 | 删掉 `pruneMissPaths` 淘汰逻辑 | `Test404PathsExpireWithWindow` FAIL |
| M5 | 401/403 也要求路径多样性 | `TestAuthFailureAlertsWithoutPathDiversity` FAIL |
| M6 | detail 去掉 `statusDist` | `TestAuthFailureAlertsWithoutPathDiversity` FAIL |
| M7 | `statusDist` 加回自加锁 | **测试超时（死锁守卫）** |

`go build ./...` = 0，`go test ./... -count=1` 全绿（internal/service 65s）。

### 已知遗留（本次未改，待定）

- `statusDist` 把 401 与 403 **合并**为 `401/403×N`，与函数名「精确状态码分布」不符。
  根因：窗口内只维护 401/403 合并的旁路计数，`WebIPStat.Status` 也只有 `4xx` 粗分类。
- 401/403 **路径多样性未纳入判定**：801 个不同路径各 1 次 403（合计 801 次）与单接口爆破
  归为同一告警文本；单接口爆破需靠 de-dupe 与人工判断。

## v3.10.0 — 2026-10-21

新增 crontab 与可疑进程监控，补上 XMRig 挖矿木马事件暴露的检测盲区。

> 背景：2026-10-20 11:47 一台 XMRig 6.25.0 挖矿木马经 Gitea 上传通道投递成功，
> 运行 28 小时未被任何现有监控规则识别（详见 `incident/20261021_xmrig-gitea-miner`）。
> 复盘出四类盲区：crontab 无监控、进程判据过窄、出站 80/443 放行、回环监听不可见。
> 本次先补前两类（后两类需抓包/DNS 层，另行设计）。

### 新增 — 配置哨兵：crontab 监控

- `sentinelDefaultFiles` 加入 `/var/spool/cron/a1`、`/var/spool/cron/root`、`/etc/crontab`。
  此前哨兵只盯 `~/.dsh/` 配置，对 crontab 完全盲区；而**本次木马第一步就是覆写 a1 的
  crontab**（清空 4 条 maibot 业务任务，替换为 `* * * * * .../jHhW5QHlX --guard`）。
- 新增三条规则（仅对 cron 类文件生效，由 `isCronFile()` 限定范围，避免误伤其他配置）：
  - `cron-every-minute`：每分钟执行（`* * * * *`），正常的运维定时任务极少用这种频率。
  - `cron-nonsystem-exe`：条目含 `/tmp` `/var/tmp` `/dev/shm` `/home` `/root` 路径。
  - `cron-random-path`：条目含 8~12 位随机目录名（`generateRandomMultiLevelPath` 特征）。
  > 本次木马的 crontab 行**三条全中**。

### 新增 — 进程守卫：可疑常驻进程判据

`scanProcGuard()` 在原有「伪内核线程」之外新增 `scanSuspiciousExecs()`，以
**exe 已删除**（`(deleted)`）为前提，再叠加四条辅助判据，**命中 ≥2 条才告警**抑制误报：

| 判据 | 含义 | 本次木马实测 |
|---|---|---|
| `exe-deleted` | `/proc/PID/exe` 处于 `(deleted)` 状态 | ✅ 三进程全部 deleted |
| `nonsystem-exe` | exe 不在 `/usr/bin /usr/lib /opt` 等系统目录 | ✅ `/main/app/gitea/data/home/` |
| `orphan-or-cron` | 父进程是 init(1) 或 CROND | ✅ ppid=1 与 ppid=CROND 各一 |
| `random-name` | 进程名为 8~12 位大小写混杂随机串 | ✅ `jHhW5QHlX` / `ySkAjJxdi` |
| `loopback-high-port` | 监听 127.0.0.1/`[::1]` 且端口 >30000 | ✅ 35815 / 35816 |

> 设计取舍：`exe-deleted` 单独列为前置条件，因为正常程序极少持有已删除的可执行文件长期
> 运行；但系统更新、部分容器运行时会出现短暂 deleted，故要求再命中一条才告警。

### 测试

- 新增 `internal/service/cron_proc_rules_test.go`：用**本次木马的真实 crontab 行与进程名**
  作为正样本，同时断言 `/main` 路径、`sshd/gitea/kworker-rcu` 等正常项**不误报**。
- 开发期该测试实际抓出 3 个 bug（见证其价值）：
  1. `cron-nonsystem-exe` 加了 `(^|\s)` 前缀 → 木马路径 `data/home/` 前是字母 `a`，漏判；
  2. `cron-random-path` 只匹配 `[a-z0-9]` → `jHhW5QHlX` 含大写，漏判；
  3. `isRandomProcName` 强制要求含数字 → `ySkAjJxdi` 无数字，漏判。
- `go test ./...` 全绿（64s）。

## v3.9.0 — 2026-09-16

修复「归属地查询失败被当成境外」导致国内 IP 被永久误封（事故：`36.23.226.29`）。

### 修复
- **geo 引入三态 `Known`**：区分「查询确认」与「查询失败/上游无数据」。
  此前两者共用 `IsCN=false`，一次网络抖动即被判「境外」并永久封禁。
- **未确认结果不落盘**：`queryGeoDisk` 仅在 `Known=true` 时写缓存。
  此前失败结果被写入 `geo_cache.json` 后读缓存优先，错误结论**永久固化、永不重查**。
- **移除两处「查不到就封」**：密码登录成功分支与失败尝试分支均改为
  `!geo.Known` 时跳过封禁判定（保留高频爆破/用户名风暴等独立规则）。
- **geo 查询可靠性**：超时 3s→8s；pconline / ip-api 各重试 1 次。

### 新增
- **白名单支持通配与 CIDR**：`36.23.x.x`、`36.23.226.0/24`，用于运营商动态 IP 段
  （手机流量等），免逐 IP 加白。精确 > 通配的语义不变，命中即豁免。
- `banExecutor` / `geoRemoteFn` 两个可注入钩子，使封禁判定与缓存策略可在无副作用下断言。

### 变更
- 版本号改为**编译期注入**：`main.go` 不再硬编码版本，唯一手工入口为 `capsule.toml`
  （dev-principles §8「版本号必须只有一个真源」）。

### 测试
新增回归网并**逐条做变异验证**（`killed` 为准）：

| 变异体 | 结果 |
|---|---|
| 拿掉通配匹配 | killed |
| `geoUnknown` 退回字符串判定 | killed（首次存活 → 补强断言后 killed）|
| 通配段比对失效 | killed |
| 密码登录分支回退 fail-close | killed（**复现事故日志** `PERM-BANNED [境外IP密码登录成功 (归属地未识别)] 36.23.226.29`）|
| 未确认结果也写缓存 | killed（首次存活 → 重写测试驱动生产函数后 killed）|

> 两个变异体首轮存活，暴露 2 处「假绿」（断言对 bug 恒真 / 测试复刻判定而非驱动生产代码），已修复。


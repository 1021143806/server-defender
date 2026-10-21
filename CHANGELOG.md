# Changelog

本项目版本号唯一手工入口：`capsule.toml` 的 `version`（构建期经 ldflags 注入 `main.version`）。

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


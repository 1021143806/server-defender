package service

import (
"testing"
)

// TestHandleSSHLineUnknownNotBanned 直接钉死 36.23.226.29 事故的判定路径：
// 密码登录成功但归属地「未确认」时，handleSSHLine 必须不封禁。
// 这是主回归网——事故当天正是这条规则把「查不到」当成「境外」而永久误封。
func TestHandleSSHLineUnknownNotBanned(t *testing.T) {
// 构造与事故完全一致的日志行（Accepted password，且归属地未识别）
line := "Sep 16 09:26:43 host sshd[1]: Accepted password for root from 36.23.226.29 port 31444 ssh2"

state := &UsernamesState{IPs: map[string]*IPRecord{}}
var lastSave int64
_ = lastSave

// 打桩：把该 IP 的 geo 设为「未确认」——通过注入缓存实现（不入网）。
// QueryGeo 会走 isPrivateOrLoopback → 内存 → 磁盘 → 远程；这里把磁盘缓存写成未确认结果。
restore := stubGeoCache(t, map[string]GeoInfo{
"36.23.226.29": {IP: "36.23.226.29", IsCN: false, Known: false, Country: "未知", Location: "归属地未识别"},
})
defer restore()

if got := handleSSHLine(state, line, nil); got {
t.Fatalf("未确认归属地时必须不封禁（返回 false），got true；"+
"records=%v", state.IPs)
}
rec := state.IPs["36.23.226.29"]
if rec != nil && rec.Banned {
t.Fatalf("未确认归属地的 IP 不得被标记 banned")
}
}

// 对照（正向）：已确认境外时，密码登录成功必须封禁——确认上面不是「一律不封」的假绿。
func TestHandleSSHLineConfirmedForeignBanned(t *testing.T) {
line := "Sep 16 09:26:43 host sshd[1]: Accepted password for root from 1.2.3.4 port 31444 ssh2"
state := &UsernamesState{IPs: map[string]*IPRecord{}}

// 记录封禁调用（不真的下发 iptables / ssh）
restoreBan := stubBanFuncs(t)
defer restoreBan()
restore := stubGeoCache(t, map[string]GeoInfo{
"1.2.3.4": {IP: "1.2.3.4", IsCN: false, Known: true, Country: "境外", Location: "美国"},
})
defer restore()

got := handleSSHLine(state, line, nil)
rec := state.IPs["1.2.3.4"]
if !got || rec == nil || !rec.Banned {
t.Fatalf("已确认境外 + 密码登录成功 必须封禁，got=%v rec=%+v", got, rec)
}
}

// 对照（正向 2）：白名单命中（含通配 36.23.x.x）时必须豁免，即使已确认境外。
// 这钉住 B2-a：通配白名单在封禁判定路径上真的生效。
func TestHandleSSHLineWildcardWhitelistExempts(t *testing.T) {
line := "Sep 16 09:26:43 host sshd[1]: Accepted password for root from 36.23.226.29 port 31444 ssh2"
state := &UsernamesState{
IPs:       map[string]*IPRecord{},
Whitelist: []string{"36.23.x.x"},
}
restoreBan := stubBanFuncs(t)
defer restoreBan()
// 即使 geo 已确认境外，白名单也必须豁免
restore := stubGeoCache(t, map[string]GeoInfo{
"36.23.226.29": {IP: "36.23.226.29", IsCN: false, Known: true, Country: "境外", Location: "美国"},
})
defer restore()

if got := handleSSHLine(state, line, nil); got {
t.Fatalf("命中通配白名单 36.23.x.x 必须豁免封禁，got true")
}
rec := state.IPs["36.23.226.29"]
if rec != nil && rec.Banned {
t.Fatalf("命中通配白名单的 IP 不得被标记 banned")
}
}

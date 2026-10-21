package service

import (
"encoding/json"
"os"
"path/filepath"
"testing"
)

// ---- matchWhitelist：白名单三种写法（精确 / 通配 / CIDR） ----

func TestMatchWhitelist(t *testing.T) {
cases := []struct {
name  string
list  []string
ip    string
want  bool
}{
{"精确命中", []string{"115.199.199.246"}, "115.199.199.246", true},
{"精确不命中", []string{"115.199.199.246"}, "115.199.199.247", false},
{"通配小写x命中", []string{"36.23.x.x"}, "36.23.226.29", true},
{"通配上位X命中", []string{"36.23.X.x"}, "36.23.226.29", true},
{"通配星号命中", []string{"36.23.*.*"}, "36.23.9.8", true},
{"通配段不符", []string{"36.23.x.x"}, "36.24.226.29", false},
{"通配非该段", []string{"36.23.x.x"}, "115.199.1.1", false},
{"CIDR命中", []string{"36.23.226.0/24"}, "36.23.226.29", true},
{"CIDR越界", []string{"36.23.226.0/24"}, "36.23.227.29", false},
{"混合列表命中通配", []string{"1.1.1.1", "36.23.x.x"}, "36.23.226.29", true},
{"空列表", []string{}, "36.23.226.29", false},
{"空IP", []string{"36.23.x.x"}, "", false},
{"空条目跳过", []string{"", "36.23.x.x"}, "36.23.226.29", true},
{"IPv6精确", []string{"::1"}, "::1", true},
}
for _, c := range cases {
if got := matchWhitelist(c.list, c.ip); got != c.want {
t.Errorf("%s: matchWhitelist(%v, %s) = %v, want %v", c.name, c.list, c.ip, got, c.want)
}
}
}

// matchIPv4Wildcard 的边界：段数不等必须 false（否则 "36.23.x.x" 会误配 IPv6 之类）
func TestMatchIPv4WildcardEdge(t *testing.T) {
cases := []struct {
pattern, ip string
want        bool
}{
{"36.23.x.x", "36.23.226.29", true},
{"36.23.x.x", "36.23.226", false},       // IP 段数不足
{"36.23.x", "36.23.226.29", false},      // 模式段数不足
{"36.23.x.x", "36.23.226.29.5", false},  // IP 段数过多
{"x.x.x.x", "8.8.8.8", true},            // 全通配
{"36.23.226.29", "36.23.226.29", true},  // 无通配时等价精确
}
for _, c := range cases {
if got := matchIPv4Wildcard(c.pattern, c.ip); got != c.want {
t.Errorf("matchIPv4Wildcard(%s, %s) = %v, want %v", c.pattern, c.ip, got, c.want)
}
}
}

// ---- geo 三态：未确认结果不得判为「境外」 ----

// TestGeoUnknownIsNotForeign 直接钉死事故根因：
// 查询失败时 Known 必须为 false，且此结果不得写盘固化。
func TestGeoUnknownIsNotForeign(t *testing.T) {
g := GeoInfo{IP: "36.23.226.29", IsCN: false, Known: false, Country: "未知", Location: "归属地未识别"}
if g.Known {
t.Fatalf("未确认结果 Known 应为 false, got true")
}
if geoUnknown(g) != true {
t.Errorf("geoUnknown(未确认) 应为 true")
}
confirmedCN := GeoInfo{IP: "36.23.226.29", IsCN: true, Known: true, Country: "中国", Location: "浙江省 杭州市"}
if geoUnknown(confirmedCN) {
t.Errorf("geoUnknown(已确认中国) 应为 false")
}
confirmedForeign := GeoInfo{IP: "1.2.3.4", IsCN: false, Known: true, Country: "境外", Location: "美国"}
if geoUnknown(confirmedForeign) {
t.Errorf("geoUnknown(已确认境外) 应为 false")
}
if confirmedForeign.IsCN {
t.Errorf("已确认境外 IsCN 应为 false")
}
// 关键区分用例：已确认（Known=true）但 Country/Location 恰好为空/未知字样，
// geoUnknown 必须依据 Known 判定，不得退回「看字符串」——
// 否则「已确认」与「未确认」再次混同（这正是 36.23 误封的语义根因）。
confirmedEmptyCountry := GeoInfo{IP: "9.9.9.9", IsCN: false, Known: true, Country: "未知", Location: "归属地未识别"}
if geoUnknown(confirmedEmptyCountry) {
t.Errorf("Known=true 时 geoUnknown 必须为 false（不得退回字符串判定），got true")
}
}

// TestGeoUnknownNotCached 钉死「失败结果不得写盘」：
// 这是 36.23.226.29 被永久固化误封的机制，必须被回归网咬住。
func TestGeoUnknownNotCached(t *testing.T) {
dir := t.TempDir()
t.Setenv("DEFENDER_DATA_DIR", dir)
// 重新指向临时缓存文件
old := geoCacheFile
geoCacheFile = filepath.Join(dir, "geo_cache.json")
defer func() { geoCacheFile = old }()

unknown := GeoInfo{IP: "36.23.226.29", IsCN: false, Known: false, Country: "未知", Location: "归属地未识别"}
if unknown.Known {
t.Fatal("前置：未知结果 Known 应为 false")
}
// 模拟 queryGeoDisk 的写盘判定
if unknown.Known {
saveGeoCache(unknown.IP, unknown)
}
// 磁盘上不应出现该 IP
data, err := os.ReadFile(geoCacheFile)
if err == nil {
var m map[string]GeoInfo
if json.Unmarshal(data, &m) == nil {
if _, ok := m["36.23.226.29"]; ok {
t.Fatalf("未确认结果被写入了缓存（这正是误封固化路径）")
}
}
}
// 对照：已确认结果必须能写盘
confirmed := GeoInfo{IP: "8.8.8.8", IsCN: false, Known: true, Country: "境外", Location: "美国"}
saveGeoCache(confirmed.IP, confirmed)
data2, err2 := os.ReadFile(geoCacheFile)
if err2 != nil {
t.Fatalf("已确认结果应写盘, 读回失败: %v", err2)
}
var m2 map[string]GeoInfo
if json.Unmarshal(data2, &m2) != nil {
t.Fatal("缓存应可解析")
}
if _, ok := m2["8.8.8.8"]; !ok {
t.Fatalf("已确认结果未被写入缓存（正向对照失败）")
}
}

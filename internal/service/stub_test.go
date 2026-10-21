package service

import (
"encoding/json"
"os"
"path/filepath"
"testing"
)

// clearGeoMem 清空 geo 内存缓存，让后续 QueryGeo 必然回落到磁盘缓存。
func clearGeoMem() {
geoMem.Range(func(k, _ any) bool {
geoMem.Delete(k)
return true
})
}

// stubGeoCache 把磁盘 geo 缓存替换为给定内容（临时目录），返回还原函数。
// QueryGeo 查找顺序为 私网 → 内存 → 磁盘 → 远程；写入磁盘即可让判定走
// 「已确认/未确认」指定路径，避免测试触网。
func stubGeoCache(t *testing.T, entries map[string]GeoInfo) func() {
t.Helper()
dir := t.TempDir()
oldFile := geoCacheFile
geoCacheFile = filepath.Join(dir, "geo_cache.json")
clearGeoMem()
if entries != nil {
b, err := json.Marshal(entries)
if err != nil {
t.Fatalf("stubGeoCache 序列化失败: %v", err)
}
if err := os.WriteFile(geoCacheFile, b, 0o600); err != nil {
t.Fatalf("stubGeoCache 写盘失败: %v", err)
}
}
return func() {
geoCacheFile = oldFile
clearGeoMem()
}
}

// stubBanFuncs 把封禁执行钩子替换为记录器，避免真的改 iptables / ssh 到中转机。
func stubBanFuncs(t *testing.T) func() {
t.Helper()
oldExec := banExecutor
banExecutor = func(ip string) { /* 测试中不下发 */ }
return func() { banExecutor = oldExec }
}

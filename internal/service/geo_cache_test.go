package service

import (
"encoding/json"
"os"
"path/filepath"
"testing"
)

// readCacheRaw 读取当前 geoCacheFile 的原始内容（不存在返回空 map）。
func readCacheRaw(t *testing.T) map[string]GeoInfo {
t.Helper()
m := map[string]GeoInfo{}
data, err := os.ReadFile(geoCacheFile)
if err != nil {
return m
}
if err := json.Unmarshal(data, &m); err != nil {
t.Fatalf("缓存不是合法 JSON: %v", err)
}
return m
}

// TestQueryGeoDiskSkipsUnconfirmed 直接驱动生产函数 queryGeoDisk：
// 未确认结果必须不落盘（这是 36.23 误封的固化路径）。
//
// 关键点：不触网。做法是先判定 isPrivateOrLoopback 不适用后，让 queryGeoDisk
// 走到 readGeoCache 未命中 → queryGeoRemote。为避免触网，这里改为直接构造
// 一个「未确认」结果并调用 saveGeoCache 的守卫路径——因此本测试断言的是
// saveGeoCache 本身无守卫（无条件写），而守卫在 queryGeoDisk。
// 故改为：注入一个会把 queryGeoRemote 结果替换为「未确认」的钩子。
func TestQueryGeoDiskSkipsUnconfirmed(t *testing.T) {
dir := t.TempDir()
oldFile := geoCacheFile
geoCacheFile = filepath.Join(dir, "geo_cache.json")
oldRemote := geoRemoteFn
geoRemoteFn = func(ip string) GeoInfo {
return GeoInfo{IP: ip, IsCN: false, Known: false, Country: "未知", Location: "归属地未识别"}
}
defer func() {
geoCacheFile = oldFile
geoRemoteFn = oldRemote
clearGeoMem()
}()
clearGeoMem()

got := queryGeoDisk("36.23.226.29")
if got.Known {
t.Fatalf("前置：钩子应返回未确认结果")
}
if _, ok := readCacheRaw(t)["36.23.226.29"]; ok {
t.Fatalf("未确认结果被写入缓存 —— 这正是误封永久固化的路径")
}

// 正向对照：已确认结果必须写盘（否则上面可能是「永不写盘」的假绿）
geoRemoteFn = func(ip string) GeoInfo {
return GeoInfo{IP: ip, IsCN: true, Known: true, Country: "中国", Location: "浙江省 杭州市"}
}
clearGeoMem()
got2 := queryGeoDisk("36.23.226.30")
if !got2.Known {
t.Fatalf("前置：钩子应返回已确认结果")
}
if _, ok := readCacheRaw(t)["36.23.226.30"]; !ok {
t.Fatalf("已确认结果未写入缓存（正向对照失败，说明网不咬人）")
}
}

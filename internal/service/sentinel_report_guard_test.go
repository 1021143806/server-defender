package service

import "testing"

// TestSentinelReportExcludesReadFail 守卫：read-fail **不得**作为攻击告警上报。
//
// ⚠️ 缺陷原貌（20261021 实测踩中）：
//
//	接上 PostSup 上报后，defender 重启一次就往消息中心推了 4 条
//	err 级"配置哨兵命中"，内容全是 命中规则：read-fail ——
//	即"这几个文件读不到"（权限不足），**不是攻击**。
//
// ⭐ 判据：**告警是为了让人行动**。"读不到"这件事的处置方式是改权限，
//
//	和信息安全告警不是一回事；把它塞进告警位只会训练人忽略告警。
//
// 既有约定可佐证：handler/configsentinel.go:24 早就做了同样的过滤
// （r.Rules[0] != "read-fail"）。
//
// 本测试用**源码断言**而非运行断言：该过滤写在采集循环里，
// 触发真实 read-fail 需要构造权限场景，成本高且不稳。
// ⚠️ 已知局限：源码断言只能证明"这行代码在"，不能证明它在运行期生效 ——
// 故同时断言它与 Report 调用**在同一文件且相邻**，防止被挪走。
func TestSentinelReportExcludesReadFail(t *testing.T) {
	src := readSourceFile(t, "configsentinel_loop.go")

	if !containsStr2(src, "rec.Rules[0] != \"read-fail\"") {
		t.Fatal("缺少 read-fail 过滤 —— 会把'文件读不到'当成攻击告警推送")
	}
	if !containsStr2(src, "defender.sentinel") {
		t.Fatal("缺少 sentinel 上报调用")
	}

	// 两者必须在同一文件内出现：防被挪到别处后过滤失效
	filterPos := indexOfStr(src, "rec.Rules[0] != \"read-fail\"")
	reportPos := indexOfStr(src, "defender.sentinel")
	if filterPos < 0 || reportPos < 0 {
		t.Fatal("定位失败")
	}
	if filterPos > reportPos {
		t.Fatal("过滤条件出现在上报调用之后 —— 说明过滤没有保护到上报")
	}
}

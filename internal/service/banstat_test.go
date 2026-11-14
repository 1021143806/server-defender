package service

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestCountBans 验证封禁统计：总数与今日新增。
//
// 需求（2026-11-14 用户提出）：封禁告警只有时间/地点，
// 看不出“已经拦了多少”——而这个数字是判断
// “攻击规模”与“防御是否生效”的直接依据。
//
// ⚠️ 用临时目录构造，不碰真实的 perm_ban.txt。
func TestCountBans(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEFENDER_DATA_DIR", dir)

	today := time.Now().Format("2006-01-02")
	content := "1.1.1.1\t\u5883\u5916IP\u62e6\u622a\t" + today + " 10:00:00\t\u7f8e\u56fd\n" +
		"2.2.2.2\t\u5883\u5916IP\u62e6\u622a\t" + today + " 11:00:00\t\u82f1\u56fd\n" +
		"3.3.3.3\t\u5883\u5916IP\u62e6\u622a\t2026-01-01 00:00:00\t\u5fb7\u56fd\n"
	if err := os.WriteFile(filepath.Join(dir, "perm_ban.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	st := CountBans()
	if st.Total != 3 {
		t.Fatalf("\U0001F534 \u603b\u6570\u5e94\u4e3a 3\uff0c\u5b9e\u5f97 %d", st.Total)
	}
	if st.Today != 2 {
		t.Fatalf("\U0001F534 \u4eca\u65e5\u65b0\u589e\u5e94\u4e3a 2\uff0c\u5b9e\u5f97 %d", st.Today)
	}
}

// TestCountBansMissingFile 守卫：文件不存在时返回零值，不 panic。
//
// ⚠️ 统计只是“附加信息”，不能因为它出错就影响封禁告警发送。
func TestCountBansMissingFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEFENDER_DATA_DIR", dir)

	st := CountBans()
	if st.Total != 0 || st.Today != 0 {
		t.Fatalf("\U0001F534 \u6587\u4ef6\u4e0d\u5b58\u5728\u65f6\u5e94\u8fd4\u56de\u96f6\u503c\uff0c\u5b9e\u5f97 total=%d today=%d", st.Total, st.Today)
	}
}

package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// readSourceFile 读取同包源文件（供"源码断言"型守卫使用）。
//
// ⚠️ 用 runtime.Caller 定位，不依赖工作目录：
// go test 的 cwd 是包目录，但不同工具链可能有差异，写死路径更脆。
func readSourceFile(t *testing.T, name string) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("无法定位测试文件位置")
	}
	p := filepath.Join(filepath.Dir(thisFile), name)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", p, err)
	}
	return string(b)
}

// containsStr2 / indexOfStr：字符串判定（避免与既有 helper 重名）。
func containsStr2(s, sub string) bool { return strings.Contains(s, sub) }

func indexOfStr(s, sub string) int { return strings.Index(s, sub) }

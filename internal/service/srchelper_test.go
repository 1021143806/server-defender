package service

import (
	"os"
	"testing"
)

// readSourceForTest 读本包的某个非测试源文件。
func readSourceForTest(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("读不到 %s: %v", name, err)
	}
	return string(b)
}

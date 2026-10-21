package service

import "testing"

func TestCronRules(t *testing.T) {
	// 本次木马的真实 crontab 行
	mal := "* * * * * /main/app/gitea/data/home/jHhW5QHlX --guard"
	if !reCronEveryMinute.MatchString(mal) {
		t.Error("❌ 未命中 cron-every-minute")
	} else {
		t.Log("✅ cron-every-minute 命中")
	}

	if !reCronNonSystemExe.MatchString(mal) {
		t.Error("❌ 未命中 cron-nonsystem-exe")
	} else {
		t.Log("✅ cron-nonsystem-exe 命中")
	}

	if !reCronRandomPath.MatchString(mal) {
		t.Error("❌ 未命中 cron-random-path")
	} else {
		t.Log("✅ cron-random-path 命中")
	}

	// 正常运维行不应误报
	normal := "0 8 * * * /usr/local/bin/backup.sh"
	if reCronEveryMinute.MatchString(normal) {
		t.Error("❌ 正常行误报 every-minute")
	}
	if reCronNonSystemExe.MatchString(normal) {
		t.Error("❌ 正常行误报 nonsystem-exe")
	}
	t.Log("✅ 正常 crontab 行无误报")

	// /main 路径不应被当可疑（本机自研项目）
	if reCronNonSystemExe.MatchString("0 3 * * * /main/app/foo/bar.sh") {
		t.Error("❌ /main 路径被误报")
	}
	t.Log("✅ /main 路径不误报")
}

func TestProcNameDetection(t *testing.T) {
	// 木马进程名（大小写混合+数字）
	if !isRandomProcName("jHhW5QHlX") {
		t.Error("❌ 未识别 jHhW5QHlX")
	}
	if !isRandomProcName("ySkAjJxdi") {
		t.Error("❌ 未识别 ySkAjJxdi")
	}
	t.Log("✅ 木马进程名识别成功")

	// 正常进程名不应误报
	for _, n := range []string{"gitea", "kworker-rcu", "sshd", "systemd", "node"} {
		if isRandomProcName(n) {
			t.Errorf("❌ 正常名误报: %s", n)
		}
	}
	t.Log("✅ 正常进程名不误报")
}

func TestSystemExePath(t *testing.T) {
	if !isSystemExePath("/usr/bin/sshd") {
		t.Error("❌ /usr/bin 应为系统路径")
	}
	if isSystemExePath("/main/app/gitea/data/home/jHhW5QHlX") {
		t.Error("❌ 木马路径被当系统路径")
	}
	if isSystemExePath("/home/a1/foo") {
		t.Error("❌ /home 应为非系统")
	}
	t.Log("✅ 路径判定正确")
}

// TestCronFalsePositives 回归：中转机实锤的 2 条误报（20261021）。
func TestCronFalsePositives(t *testing.T) {
	// ① acme.sh 证书续期：/root/.acme.sh 是其标准安装位置。
	acme := `40 3,9,15,21 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null`
	if reCronNonSystemExe.MatchString(acme) && !isCronPathAllowlisted(acme) {
		t.Error("❌ acme.sh 仍误报 cron-nonsystem-exe")
	}
	t.Log("✅ acme.sh 不误报")

	// ② 自研守护脚本每分钟执行属正常（中转机 my800-watch.sh）。
	watch := `* * * * * /bin/bash $HOME/bin/my800-watch.sh >/dev/null 2>&1`
	suspect := reCronEveryMinute.MatchString(watch) &&
		(reCronNonSystemExe.MatchString(watch) || reCronRandomPath.MatchString(watch)) &&
		!isCronPathAllowlisted(watch)
	if suspect {
		t.Error("❌ 正常守护脚本误报 cron-every-minute")
	}
	t.Log("✅ 自研守护脚本不误报")

	// ③ 但真木马必须仍被抓住。
	mal := "* * * * * /main/app/gitea/data/home/jHhW5QHlX --guard"
	suspectMal := reCronEveryMinute.MatchString(mal) &&
		(reCronNonSystemExe.MatchString(mal) || reCronRandomPath.MatchString(mal)) &&
		!isCronPathAllowlisted(mal)
	if !suspectMal {
		t.Error("❌ 真木马漏判！")
	}
	t.Log("✅ 真木马仍被抓住")
}

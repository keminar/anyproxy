package conf

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDirectEntryACLRejectsMalformedConfig(t *testing.T) {
	previous := RouterConfig()
	t.Cleanup(func() { SetRouterConfig(previous) })
	for _, profile := range []string{"client", "clients"} {
		t.Run(profile, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "router.yaml")
			config := func(field string) string {
				body := "direct:\n  rules:\n    - listen: '0.0.0.0:2222'\n      forward: {email: target@example.com, tag: ssh}\n      " + field + "\n"
				if profile == "clients" {
					body = "- " + strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\n  ") + "\n"
				}
				return "websocket:\n  " + profile + ":\n    " + strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\n    ") + "\n"
			}
			write := func(field string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(config(field)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write("allowIP: [192.168.0.0/16]")
			if err := reloadRouterConfig(path); err != nil {
				t.Fatal(err)
			}
			valid := RouterConfig()
			for i, field := range []string{
				"allowIP: {cidr: 192.168.0.0/16}",
				"allowIP: 192.168.0.0/16",
				"allowIP: [invalid-CIDR]",
				"allowIp: [192.168.0.0/16]",
				"allowIP: []\n      allowIP: [192.168.0.0/16]",
			} {
				t.Run(fmt.Sprint(i), func(t *testing.T) {
					write(field)
					if _, err := LoadRouterConfig(path); err == nil {
						t.Fatal("malformed ACL accepted at startup")
					}
					if err := reloadRouterConfig(path); err == nil {
						t.Fatal("malformed ACL accepted on reload")
					}
					if RouterConfig() != valid {
						t.Fatal("rejected reload replaced valid policy")
					}
				})
			}
			write("allowIP: []")
			if err := reloadRouterConfig(path); err != nil {
				t.Fatalf("explicit unrestricted ACL: %v", err)
			}
		})
	}
}

// TestNotifyReloadOnAtomicSave 验证「写临时文件再 rename 覆盖」的原子保存(Linux 上
// vim/VSCode/sed -i 的默认行为)能触发配置重载。旧实现直接 watch 文件, rename 会替换
// inode 使 watch 失效且收不到 Write 事件, 因此不会重载; 改为 watch 目录后应能捕获。
func TestNotifyReloadOnAtomicSave(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "router.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: \"3000\"\nwatcher: true\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// 先按正常流程加载一次
	conf, err := LoadRouterConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	SetRouterConfig(&conf)
	if RouterConfig().Listen != "3000" {
		t.Fatalf("initial listen = %q, want 3000", RouterConfig().Listen)
	}

	go notify(cfgPath)
	// 等待 watcher.Add(dir) 生效
	time.Sleep(300 * time.Millisecond)

	// 原子保存: 写临时文件后 rename 覆盖(替换 inode)
	tmp := filepath.Join(dir, ".router.yaml.tmp")
	if err := os.WriteFile(tmp, []byte("listen: \"4000\"\nwatcher: true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, cfgPath); err != nil {
		t.Fatal(err)
	}

	// 防抖 200ms + 事件延迟, 轮询等待重载生效
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if RouterConfig().Listen == "4000" {
			return // 重载成功
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("config not reloaded after atomic save: listen = %q, want 4000", RouterConfig().Listen)
}

func TestReloadKeepsLastValidSecurityConfig(t *testing.T) {
	old := RouterConfig()
	t.Cleanup(func() { SetRouterConfig(old) })
	path := filepath.Join(t.TempDir(), "router.yaml")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("listen: '3000'\nallowIP: [192.0.2.0/24]\nwebsocket:\n  server:\n    allowIP: [2001:db8::/32]\n")
	if err := reloadRouterConfig(path); err != nil {
		t.Fatal(err)
	}
	valid := RouterConfig()
	for _, content := range []string{
		"allowIP: 192.0.2.0/24\n",
		"allowIP: [invalid-CIDR]\n",
		"allowIP: [192.0.2.0/24\n",
		"- not a mapping\n",
		"allowIP: [192.0.2.0/24]\nallowIP: []\n",
		"allowIp: [192.0.2.0/24]\n",
		"websocket:\n  server:\n    allowIP: wrong-type\n",
		"websocket:\n  server:\n    trustedProxies: [invalid-CIDR]\n",
		"hosts:\n  - name: example.org\n    allowIP: not-a-list\n",
		"hosts:\n  - name: example.org\n    target: dne\n",
		"---\nallowIP: []\n---\nlisten: '4000'\n",
		"# incomplete save\n",
	} {
		write(content)
		if err := reloadRouterConfig(path); err == nil {
			t.Errorf("invalid configuration was accepted: %q", content)
		}
		if RouterConfig() != valid {
			t.Fatalf("invalid reload replaced previous snapshot: %q", content)
		}
	}
	// Unknown keys and non-critical type errors must not block an otherwise valid reload.
	write("listen: '4000'\nallowIP: [198.51.100.0/24]\nfutureOption: {nested: true}\nlog: {dir: [not-a-string]}\n")
	if err := reloadRouterConfig(path); err != nil {
		t.Fatal(err)
	}
	if cfg := RouterConfig(); cfg == valid || cfg.Listen != "4000" || len(cfg.AllowIP) != 1 || cfg.AllowIP[0] != "198.51.100.0/24" {
		t.Fatal("corrected configuration was not published")
	}
}

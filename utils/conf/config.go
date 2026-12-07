package conf

import (
	"fmt"
	"log"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
)

var routerConfig atomic.Pointer[Router]

// RouterConfig 返回当前生效的配置。并发安全，热加载时可能被 notify 协程替换。
func RouterConfig() *Router {
	return routerConfig.Load()
}

// SetRouterConfig 原子替换当前生效的配置。
func SetRouterConfig(r *Router) {
	routerConfig.Store(r)
}

// LoadAllConfig 加载顺序要求，不写成init
func LoadAllConfig(filePath string) {
	var err error
	if filePath == "" {
		filePath, err = GetPath("router.yaml")
	} else if !fileExists(filePath) {
		filePath, err = GetPath(filePath)
	}
	if err != nil {
		log.Println(fmt.Sprintf("config file %s path err:%s", "router", err.Error()))
		return
	}
	conf, err := LoadRouterConfig(filePath)
	if err != nil {
		log.Println(fmt.Sprintf("config file %s load err:%s", "router", err.Error()))
		return
	}
	SetRouterConfig(&conf)
	if conf.Watcher {
		go notify(filePath)
	}
}

func notify(filePath string) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		log.Println("config new notify watcher err", err)
		return
	}
	defer watcher.Close()

	// 监听所在「目录」而非文件本身。很多编辑器/工具在 Linux 上采用「写临时文件再 rename
	// 覆盖」的原子保存(vim 默认、VS Code、sed -i 等), 会替换文件的 inode。直接 watch 文件时
	// inotify 只收到 RENAME/REMOVE 且 watch 随之失效, 收不到 WRITE, 因此 Linux 不会重载;
	// Windows 多为就地写入才恰好触发 WRITE。改为 watch 目录后, 对目标文件的 Write/Create/
	// Rename 都能捕获, 且目录 watch 不因 inode 变化而失效。
	dir := filepath.Dir(filePath)
	target := filepath.Clean(filePath)

	err = watcher.Add(dir)
	if err != nil {
		log.Println("config notify add dir err", err)
		return
	}

	// 合并短时间内的多次事件: 原子保存常一次触发 Rename+Create+Chmod 多个事件,
	// 就地写入也可能触发多次 Write。由同一个循环执行重载，避免并发发布旧快照。
	const debounceWait = 200 * time.Millisecond
	var debounce *time.Timer
	var fire <-chan time.Time
	defer func() {
		if debounce != nil {
			debounce.Stop()
		}
	}()
	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			// 只关心目标文件, 忽略同目录下其它文件的事件
			if filepath.Clean(event.Name) != target {
				continue
			}
			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
				continue
			}
			if debounce == nil {
				debounce = time.NewTimer(debounceWait)
			} else {
				debounce.Reset(debounceWait)
			}
			fire = debounce.C
		case <-fire:
			fire = nil
			if err := reloadRouterConfig(filePath); err != nil {
				log.Printf("config reload rejected; previous configuration retained: %v", err)
			} else {
				log.Println("config file reloaded:", filePath)
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			log.Println("config notify watcher error:", err)
		}
	}
}

// Parse and validate the whole candidate before publishing any part of it.
func reloadRouterConfig(filePath string) error {
	candidate, err := LoadRouterConfig(filePath)
	if err != nil {
		return err
	}
	SetRouterConfig(&candidate)
	return nil
}

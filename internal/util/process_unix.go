//go:build !windows

package util

import "syscall"

func DetachedProcessAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

func ReplaceCurrentProcess(path string, args, env []string) error {
	return syscall.Exec(path, args, env)
}

func CleanupStaleUpgradeArtifacts() {}

func SpawnDetachedWindowsRestart(string, []string) error {
	return syscall.ENOSYS
}

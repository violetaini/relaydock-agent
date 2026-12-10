package util

import (
	"errors"
	"syscall"
)

func DetachedProcessAttributes() *syscall.SysProcAttr { return nil }

func ReplaceCurrentProcess(string, []string, []string) error {
	return errors.New("in-place process replacement is unavailable on Windows")
}

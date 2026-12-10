//go:build !windows

package limiter

import (
	"errors"
	"os"
	"path/filepath"
)

func commitPersistentFile(temp, path string) error {
	if err := os.Rename(temp, path); err != nil {
		return err
	}
	return syncPersistentDirectory(path)
}

func removePersistentFileDurable(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncPersistentDirectory(path)
}

func syncPersistentDirectory(path string) error {
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

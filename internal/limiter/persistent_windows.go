package limiter

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func commitPersistentFile(temp, path string) error {
	from, err := windows.UTF16PtrFromString(temp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// NTFS does not support directory fsync through os.File. Flush the move
	// itself as well as syncing the temporary file before calling this helper.
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func removePersistentFileDurable(path string) error {
	tombstone, err := os.CreateTemp(filepath.Dir(path), ".limiter-removed-*")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	name := tombstone.Name()
	defer os.Remove(name)
	if err := tombstone.Close(); err != nil {
		return err
	}
	if err := commitPersistentFile(path, name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

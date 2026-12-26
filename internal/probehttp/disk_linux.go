//go:build linux

package probehttp

import "golang.org/x/sys/unix"

func AvailableBytesAt(dir string) (uint64, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, false
	}
	if st.Bavail == 0 || st.Bsize <= 0 {
		return 0, true
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true
}

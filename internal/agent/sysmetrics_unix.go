//go:build !windows

package agent

import (
	"os"

	"golang.org/x/sys/unix"
)

func readHostCPUTimes() (cpuTimes, bool)   { return readCPUTimes() }
func readHostMemory() (int64, int64, bool) { return readMem() }
func readHostLoadAvg() string              { return readLoadAvg() }
func readHostProcessCount() int            { return 0 }

func readHostUptimeSec() int64 {
	return parseProcUptimeFile("/proc/uptime")
}

func (c *Client) getSystemNetworkStats() (int64, int64) {
	return readProcNetworkStats()
}

func readDisk() (used, total int64, ok bool) {
	path := "/"
	// OpenWrt can boot with a read-only squashfs root and a writable overlay.
	if _, err := os.Stat("/etc/openwrt_release"); err == nil {
		if info, err := os.Stat("/overlay"); err == nil && info.IsDir() {
			path = "/overlay"
		}
	}
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	blockSize := int64(st.Bsize)
	total = int64(st.Blocks) * blockSize
	if total <= 0 {
		return 0, 0, false
	}
	return total - int64(st.Bavail)*blockSize, total, true
}

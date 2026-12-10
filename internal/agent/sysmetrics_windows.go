package agent

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	getSystemTimes       = kernel32.NewProc("GetSystemTimes")
	globalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
)

func readHostCPUTimes() (cpuTimes, bool) {
	var idle, kernel, user windows.Filetime
	result, _, _ := getSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)),
	)
	ticks := func(ft windows.Filetime) uint64 {
		return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
	}
	return cpuTimes{idle: ticks(idle), total: ticks(kernel) + ticks(user)}, result != 0
}

type memoryStatus struct {
	length, load                     uint32
	totalPhysical, availablePhysical uint64
	totalPageFile, availablePageFile uint64
	totalVirtual, availableVirtual   uint64
	availableExtendedVirtual         uint64
}

func readHostMemory() (used, total int64, ok bool) {
	var status memoryStatus
	status.length = uint32(unsafe.Sizeof(status))
	result, _, _ := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	if result == 0 || status.totalPhysical == 0 {
		return 0, 0, false
	}
	return int64(status.totalPhysical - status.availablePhysical), int64(status.totalPhysical), true
}

func readHostLoadAvg() string { return "" }

func readDisk() (used, total int64, ok bool) {
	root := filepath.VolumeName(os.Getenv("SystemRoot"))
	if root == "" {
		return 0, 0, false
	}
	volume, err := windows.UTF16PtrFromString(root + `\`)
	if err != nil {
		return 0, 0, false
	}
	var capacity, free uint64
	if err := windows.GetDiskFreeSpaceEx(volume, nil, &capacity, &free); err != nil || capacity == 0 {
		return 0, 0, false
	}
	return int64(capacity - free), int64(capacity), true
}

func (c *Client) getSystemNetworkStats() (rxBytes, txBytes int64) {
	var table *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &table); err != nil {
		return 0, 0
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for _, iface := range unsafe.Slice(&table.Table[0], int(table.NumEntries)) {
		const hardwareInterface = 1 // MIB_IF_ROW2.InterfaceAndOperStatusFlags.HardwareInterface
		if iface.InterfaceAndOperStatusFlags&hardwareInterface != 0 {
			rxBytes += int64(iface.InOctets)
			txBytes += int64(iface.OutOctets)
		}
	}
	return rxBytes, txBytes
}

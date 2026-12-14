package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	getSystemTimes       = kernel32.NewProc("GetSystemTimes")
	globalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	getTickCount64       = kernel32.NewProc("GetTickCount64")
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

func readHostProcessCount() int {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return 0
	}
	count := 1
	for windows.Process32Next(snap, &entry) == nil {
		count++
	}
	return count
}

func readHostUptimeSec() int64 {
	r1, r2, _ := getTickCount64.Call()
	var ms uint64
	if runtime.GOARCH == "386" {
		ms = uint64(r1) | (uint64(r2) << 32)
	} else {
		ms = uint64(r1)
	}
	if ms == 0 {
		return 0
	}
	return int64(ms / 1000)
}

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

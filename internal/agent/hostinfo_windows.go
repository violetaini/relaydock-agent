//go:build windows

package agent

import (
	"runtime"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func detectHostInfo() HostInfo {
	info := HostInfo{
		OSName:   "windows",
		HostArch: runtime.GOARCH,
		CPUCores: runtime.NumCPU(),
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		product, _, _ := k.GetStringValue("ProductName")
		build, _, _ := k.GetStringValue("CurrentBuildNumber")
		if build == "" {
			build, _, _ = k.GetStringValue("CurrentBuild")
		}
		info.OSVersion = formatWindowsProductName(product, build)
		if info.OSVersion == "Windows" {
			if edition, _, _ := k.GetStringValue("EditionID"); strings.TrimSpace(edition) != "" {
				info.OSVersion = normalizeSingleLine("Windows " + edition)
			}
		}
		k.Close()
	} else {
		info.OSVersion = "Windows"
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE); err == nil {
		if model, _, _ := k.GetStringValue("ProcessorNameString"); strings.TrimSpace(model) != "" {
			info.CPUModel = normalizeSingleLine(model)
		}
		k.Close()
	}

	return info
}

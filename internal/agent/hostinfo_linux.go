//go:build linux

package agent

import (
	"os"
	"runtime"
)

func detectHostInfo() HostInfo {
	info := HostInfo{
		OSName:    "linux",
		OSVersion: "Linux",
		HostArch:  runtime.GOARCH,
		CPUCores:  runtime.NumCPU(),
	}

	if data, err := os.ReadFile("/etc/openwrt_release"); err == nil {
		name, ver := parseOSReleaseContent(string(data), "openwrt")
		info.OSName = name
		if ver != "" {
			info.OSVersion = ver
		}
	} else {
		for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
			if data, err := os.ReadFile(p); err == nil {
				name, ver := parseOSReleaseContent(string(data), "linux")
				if name != "" {
					info.OSName = name
				}
				if ver != "" {
					info.OSVersion = ver
				}
				break
			}
		}
	}

	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		if model := parseProcCPUModel(string(data)); model != "" {
			info.CPUModel = model
		}
	}

	return info
}

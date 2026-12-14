//go:build !windows && !linux

package agent

import "runtime"

func detectHostInfo() HostInfo {
	name := runtime.GOOS
	version := runtime.GOOS
	if runtime.GOOS == "darwin" {
		name = "macos"
		version = "macOS"
	}
	return HostInfo{
		OSName:    name,
		OSVersion: version,
		HostArch:  runtime.GOARCH,
		CPUCores:  runtime.NumCPU(),
	}
}

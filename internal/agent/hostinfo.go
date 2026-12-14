package agent

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// HostInfo describes static host identity reported by the agent for probe UI cards and detail pages.
type HostInfo struct {
	OSName    string
	OSVersion string
	HostArch  string
	CPUModel  string
	CPUCores  int
}

func normalizeSingleLine(raw string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
}

func parseProcUptimeFile(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return parseProcUptime(string(data))
}

func parseProcUptime(raw string) int64 {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v <= 0 {
		return 0
	}
	return int64(v)
}

func unquoteReleaseValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return strings.TrimSpace(v[1 : len(v)-1])
	}
	return v
}

func parseOSReleaseContent(raw, goOS string) (osName, osVersion string) {
	vals := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals[strings.TrimSpace(k)] = unquoteReleaseValue(v)
	}
	id := strings.ToLower(strings.TrimSpace(vals["ID"]))
	if id == "" {
		id = strings.ToLower(strings.TrimSpace(vals["DISTRIB_ID"]))
	}
	if id == "" {
		id = goOS
	}
	ver := normalizeSingleLine(vals["PRETTY_NAME"])
	if ver == "" {
		ver = normalizeSingleLine(vals["DISTRIB_DESCRIPTION"])
	}
	if ver == "" {
		name := normalizeSingleLine(vals["NAME"])
		vid := normalizeSingleLine(vals["VERSION_ID"])
		switch {
		case name != "" && vid != "":
			ver = name + " " + vid
		case name != "":
			ver = name
		default:
			ver = id
		}
	}
	return normalizeOSFamily(id, ver), ver
}

func normalizeOSFamily(id, version string) string {
	combined := strings.ToLower(strings.TrimSpace(id + " " + version))
	switch {
	case strings.Contains(combined, "windows"):
		return "windows"
	case strings.Contains(combined, "openwrt"):
		return "openwrt"
	case strings.Contains(combined, "ubuntu"):
		return "ubuntu"
	case strings.Contains(combined, "debian"):
		return "debian"
	case strings.Contains(combined, "alpine"):
		return "alpine"
	case strings.Contains(combined, "rocky"):
		return "rocky"
	case strings.Contains(combined, "alma"):
		return "almalinux"
	case strings.Contains(combined, "centos"):
		return "centos"
	case strings.Contains(combined, "fedora"):
		return "fedora"
	case strings.Contains(combined, "arch"):
		return "arch"
	case strings.Contains(combined, "opensuse") || strings.Contains(combined, "suse"):
		return "opensuse"
	case strings.Contains(combined, "oracle") || id == "ol":
		return "oracle"
	case strings.Contains(combined, "kali"):
		return "kali"
	case strings.Contains(combined, "raspbian"):
		return "raspbian"
	case strings.Contains(combined, "darwin") || strings.Contains(combined, "macos"):
		return "macos"
	case strings.Contains(combined, "freebsd"):
		return "freebsd"
	case id != "":
		return id
	default:
		return runtime.GOOS
	}
}

func parseProcCPUModel(raw string) string {
	var fallback string
	var armImpl, armPart string
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := normalizeSingleLine(v)
		if val == "" {
			continue
		}
		switch key {
		case "model name", "cpu model":
			return val
		case "model", "hardware", "system type", "machine":
			if fallback == "" {
				fallback = val
			}
		case "cpu implementer":
			if armImpl == "" {
				armImpl = strings.ToLower(val)
			}
		case "cpu part":
			if armPart == "" {
				armPart = strings.ToLower(val)
			}
		}
	}
	if fallback != "" {
		return fallback
	}
	if armImpl == "0x41" {
		switch armPart {
		case "0xd0c":
			return "ARM Neoverse-N1"
		case "0xd40":
			return "ARM Neoverse-V1"
		case "0xd49":
			return "ARM Neoverse-N2"
		case "0xd07":
			return "ARM Cortex-A57"
		case "0xd03":
			return "ARM Cortex-A53"
		case "0xd08":
			return "ARM Cortex-A72"
		}
	}
	return ""
}

func formatWindowsProductName(productName, buildNumber string) string {
	name := normalizeSingleLine(productName)
	if name == "" {
		return "Windows"
	}
	build, err := strconv.Atoi(strings.TrimSpace(buildNumber))
	if err == nil && build >= 22000 && strings.Contains(name, "Windows 10") && !strings.Contains(strings.ToLower(name), "server") {
		name = strings.Replace(name, "Windows 10", "Windows 11", 1)
	}
	return name
}

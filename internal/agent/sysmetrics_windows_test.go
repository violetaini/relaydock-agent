package agent

import (
	"strings"
	"testing"
	"time"
)

func TestWindowsProbeMetrics(t *testing.T) {
	if times, ok := readHostCPUTimes(); !ok || times.total == 0 || times.idle > times.total {
		t.Fatalf("invalid CPU counters: %+v, available=%t", times, ok)
	}
	if used, total, ok := readHostMemory(); !ok || total <= 0 || used < 0 || used > total {
		t.Fatalf("invalid memory counters: %d/%d, available=%t", used, total, ok)
	}
	if used, total, ok := readDisk(); !ok || total <= 0 || used < 0 || used > total {
		t.Fatalf("invalid disk counters: %d/%d, available=%t", used, total, ok)
	}
	if procs := readHostProcessCount(); procs <= 0 {
		t.Fatalf("expected positive Windows process count, got %d", procs)
	}
	if uptime := readHostUptimeSec(); uptime <= 0 {
		t.Fatalf("expected positive Windows uptime_sec, got %d", uptime)
	}
	sc := newSysMetricsCollector()
	first := sc.sample(true, false, false)
	if !first.HasCPU || first.LoadAvg == "" || !strings.Contains(first.LoadAvg, "1/") {
		t.Fatalf("expected loadavg with 1/<procs> on first sample, got %+v", first)
	}
	if first.OSName != "windows" || first.OSVersion == "" || first.HostArch == "" || first.CPUCores <= 0 || first.UptimeSec <= 0 {
		t.Fatalf("expected Windows host metadata in sample, got %+v", first)
	}
	// Advance EWMA with synthetic CPU load to verify load1 calculation
	l1, l5, l15 := sc.updateLoadEWMA(time.Now().Add(5*time.Second), 50, true, 4)
	if l1 <= 0 || l5 <= 0 || l15 <= 0 {
		t.Fatalf("expected positive EWMA load values, got %v %v %v", l1, l5, l15)
	}
	client := &Client{}
	if rx, tx := client.getSystemNetworkStats(); rx < 0 || tx < 0 {
		t.Fatalf("invalid network counters: receive=%d transmit=%d", rx, tx)
	}
}

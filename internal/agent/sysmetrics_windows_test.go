package agent

import "testing"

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
	client := &Client{}
	if rx, tx := client.getSystemNetworkStats(); rx < 0 || tx < 0 {
		t.Fatalf("invalid network counters: receive=%d transmit=%d", rx, tx)
	}
}

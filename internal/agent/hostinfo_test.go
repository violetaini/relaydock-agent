package agent

import "testing"

func TestParseOSReleaseContent(t *testing.T) {
	cases := []struct {
		name        string
		raw         string
		goOS        string
		wantName    string
		wantVersion string
	}{
		{
			name:        "debian",
			raw:         "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
			goOS:        "linux",
			wantName:    "debian",
			wantVersion: "Debian GNU/Linux 12 (bookworm)",
		},
		{
			name:        "openwrt",
			raw:         "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.3'\nDISTRIB_DESCRIPTION='OpenWrt 23.05.3 r23809-234f1a2efa'\n",
			goOS:        "openwrt",
			wantName:    "openwrt",
			wantVersion: "OpenWrt 23.05.3 r23809-234f1a2efa",
		},
		{
			name:        "ubuntu fallback without pretty name",
			raw:         "ID=ubuntu\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n",
			goOS:        "linux",
			wantName:    "ubuntu",
			wantVersion: "Ubuntu 24.04",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotName, gotVer := parseOSReleaseContent(tc.raw, tc.goOS)
			if gotName != tc.wantName || gotVer != tc.wantVersion {
				t.Fatalf("got (%q, %q), want (%q, %q)", gotName, gotVer, tc.wantName, tc.wantVersion)
			}
		})
	}
}

func TestParseProcCPUModelAndUptime(t *testing.T) {
	cpuInfo := "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Platinum 8255C CPU @ 2.50GHz\n"
	if got := parseProcCPUModel(cpuInfo); got != "Intel(R) Xeon(R) Platinum 8255C CPU @ 2.50GHz" {
		t.Fatalf("got CPU model %q", got)
	}
	armInfo := "processor\t: 0\nBogoMIPS\t: 50.00\nCPU implementer\t: 0x41\nCPU part\t: 0xd0c\n"
	if got := parseProcCPUModel(armInfo); got != "ARM Neoverse-N1" {
		t.Fatalf("got ARM CPU model %q, want ARM Neoverse-N1", got)
	}
	if got := parseProcUptime("2879412.45 11223344.10\n"); got != 2879412 {
		t.Fatalf("got uptime %d, want 2879412", got)
	}
}

func TestFormatWindowsProductName(t *testing.T) {
	if got := formatWindowsProductName("Windows 10 IoT Enterprise LTSC 2021", "19044"); got != "Windows 10 IoT Enterprise LTSC 2021" {
		t.Fatalf("got %q", got)
	}
	if got := formatWindowsProductName("Windows 10 Pro", "22631"); got != "Windows 11 Pro" {
		t.Fatalf("got %q", got)
	}
	if got := formatWindowsProductName("Windows Server 2022 Standard", "20348"); got != "Windows Server 2022 Standard" {
		t.Fatalf("got %q", got)
	}
}

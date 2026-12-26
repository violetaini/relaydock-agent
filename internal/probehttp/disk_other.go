//go:build !linux

package probehttp

func AvailableBytesAt(string) (uint64, bool) {
	return 0, false
}

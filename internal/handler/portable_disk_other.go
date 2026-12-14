//go:build !linux

package handler

func availableBytesAt(string) (uint64, bool) {
	return 0, false
}

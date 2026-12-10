package handler

import (
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

var hostPortProbe = net.ListenConfig{
	Control: func(_, _ string, socket syscall.RawConn) error {
		var optionErr error
		if err := socket.Control(func(handle uintptr) {
			const soExclusiveAddrUse = ^windows.SO_REUSEADDR
			optionErr = windows.SetsockoptInt(windows.Handle(handle), windows.SOL_SOCKET, soExclusiveAddrUse, 1)
		}); err != nil {
			return err
		}
		return optionErr
	},
}

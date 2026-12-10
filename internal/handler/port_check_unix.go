//go:build !windows

package handler

import "net"

var hostPortProbe net.ListenConfig

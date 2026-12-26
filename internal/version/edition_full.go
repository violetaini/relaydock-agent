//go:build !lite

package version

// Edition identifies whether the running binary includes the full Xray/management
// stack ("full") or only the lightweight monitoring/WebSSH probe runtime ("lite").
const Edition = "full"

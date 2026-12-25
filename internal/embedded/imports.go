package embedded

// Xray-core v26.12+ registers proxies, transports, and command services via
// core/creators.go and direct wiring in core.NewWithContext. Keep only the
// external confloader registration needed by embedded config loading.
import (
	_ "github.com/xtls/xray-core/main/confloader"
)

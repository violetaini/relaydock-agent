package dispatcher

import (
	"github.com/violetaini/relaydock-agent/internal/limiter"
)

// New creates a custom RelayDock dispatcher with its rate limiter initialized.
// Attach it to core.NewWithContext via core.WithCustomDispatcher so Xray's
// runtime initializes it with Outbound, Router, Policy, Stats, and FakeDNS.
func New() *Dispatcher {
	return &Dispatcher{
		Limiter: limiter.New(),
	}
}

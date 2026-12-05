package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/violetaini/relaydock-agent/internal/agent"
	"github.com/violetaini/relaydock-agent/internal/config"
)

func runProbe(cfg *config.Config, configPath string) {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	client := agent.NewClient(cfg)
	client.SetConfigPath(configPath)

	var ready sync.Once
	client.SetListenGateHooks(func() {
		ready.Do(func() {
			if socket := os.Getenv("NOTIFY_SOCKET"); socket != "" {
				conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
				if err != nil {
					log.Printf("Probe readiness notification failed: %v", err)
					return
				}
				defer conn.Close()
				if _, err := conn.Write([]byte("READY=1")); err != nil {
					log.Printf("Probe readiness notification failed: %v", err)
				}
			}
		})
	}, nil)

	log.Print("Starting RelayDock monitoring probe")
	client.Start(ctx)
	<-ctx.Done()
	client.Stop()
}

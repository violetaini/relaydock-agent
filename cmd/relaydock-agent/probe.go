//go:build !lite

package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/violetaini/relaydock-agent/internal/agent"
	"github.com/violetaini/relaydock-agent/internal/config"
	"github.com/violetaini/relaydock-agent/internal/constants"
	"github.com/violetaini/relaydock-agent/internal/handler"
)

func runProbe(cfg *config.Config, configPath, readyFile string) {
	setupMemoryLimitForMode(config.XrayModeProbe)
	client := agent.NewClient(cfg)
	client.SetConfigPath(configPath)
	manageHandler := handler.NewManageHandler(cfg.Token, cfg.RestartMethod, cfg.RestartCommand)
	manageHandler.SetConfigPath(configPath)
	manageHandler.SetMasterURL(cfg.MasterURL)
	manageHandler.SetXrayMode(cfg.XrayMode)
	mux := http.NewServeMux()
	mux.HandleFunc(constants.PathChildSystemInfo, manageHandler.HandleSystemInfo)
	mux.HandleFunc(constants.PathChildAgentUpgradeStream, manageHandler.HandleAgentUpgradeStream)
	client.SetRPCMux(mux)
	log.Print("Starting RelayDock monitoring probe")
	if readyFile != "" {
		runPortableClient(client, readyFile)
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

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

	client.Start(ctx)
	<-ctx.Done()
	client.Stop()
}

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/violetaini/relaydock-agent/internal/agent"
	"github.com/violetaini/relaydock-agent/internal/config"
	"github.com/violetaini/relaydock-agent/internal/constants"
	"github.com/violetaini/relaydock-agent/internal/util"
)

func configurePortableAgent(cfg *config.Config, configPath string) {
	if configPath == "" {
		log.Fatal("Portable Agent requires a configuration file")
	}
	if err := cfg.ValidateEncryptedWebSocket(); err != nil {
		log.Fatalf("Portable Agent: %v", err)
	}
	util.EnablePortableAgent()
	cfg.ListenPort = "0"
	cfg.PreserveXrayConfig = true
	cfg.LogPath = filepath.Join(filepath.Dir(configPath), "agent.log")
	if cfg.XrayMode == config.XrayModeProbe {
		return
	}
	stateDir, err := filepath.Abs(filepath.Dir(configPath))
	if err != nil {
		log.Fatalf("Resolve portable Xray directory: %v", err)
	}
	constants.DefaultXrayConfigPaths = []string{filepath.Join(stateDir, "xray", "config.json")}
	executable, err := os.Executable()
	if err != nil {
		log.Fatalf("Resolve portable Agent binary path: %v", err)
	}
	if err := os.Setenv("XRAY_LOCATION_ASSET", filepath.Dir(executable)); err != nil {
		log.Fatalf("Set portable Xray geodata directory: %v", err)
	}
}

func runPortableClient(client *agent.Client, readyFile string) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if readyFile != "" {
		var once sync.Once
		client.SetListenGateHooks(func() {
			once.Do(func() {
				if err := os.WriteFile(readyFile, nil, 0600); err != nil {
					log.Printf("Write Agent readiness file: %v", err)
				}
			})
		}, nil)
	}
	client.Start(ctx)
	<-ctx.Done()
	client.Stop()
}

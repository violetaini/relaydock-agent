//go:build lite

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync"
	"syscall"

	"github.com/violetaini/relaydock-agent/internal/agent"
	"github.com/violetaini/relaydock-agent/internal/config"
	"github.com/violetaini/relaydock-agent/internal/probehttp"
	"github.com/violetaini/relaydock-agent/internal/selfupdate"
	"github.com/violetaini/relaydock-agent/internal/util"
	"github.com/violetaini/relaydock-agent/internal/version"
)

const defaultProbeMemLimitBytes = 24 << 20

func setupLiteMemoryLimit() {
	if debug.SetMemoryLimit(-1) != 1<<63-1 {
		return
	}
	if v := os.Getenv("RELAYDOCK_MEM_LIMIT_MB"); v != "" {
		if mb, err := strconv.Atoi(v); err == nil && mb > 0 {
			debug.SetMemoryLimit(int64(mb) << 20)
			log.Printf("[Main] probe memory soft limit %d MiB (RELAYDOCK_MEM_LIMIT_MB)", mb)
			return
		}
	}
	debug.SetMemoryLimit(defaultProbeMemLimitBytes)
	log.Printf("[Main] probe memory soft limit %d MiB", defaultProbeMemLimitBytes>>20)
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "__supports-probe" {
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "__version" {
		fmt.Println(version.Version)
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "__verify-update" {
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "usage: relaydock-agent __verify-update <binary> <sig>")
			os.Exit(2)
		}
		if err := selfupdate.VerifyFile(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, "verify failed:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	configPath := flag.String("config", "", "Path to config file (YAML)")
	configPathShort := flag.String("c", "", "Path to config file (YAML, shorthand)")
	portable := flag.Bool("portable", runtime.GOOS == "windows", "Run as a portable probe")
	readyFile := flag.String("ready-file", "", "Optional readiness marker file")
	showVersion := flag.Bool("version", false, "Show version")
	flag.Parse()

	if *showVersion {
		fmt.Printf("relaydock-agent %s (%s)\n", version.Version, version.Edition)
		return
	}

	cfgFile := *configPath
	if cfgFile == "" {
		cfgFile = *configPathShort
	}
	if cfgFile == "" {
		if _, err := os.Stat("config.yaml"); err == nil {
			cfgFile = "config.yaml"
		}
	}

	var (
		cfg *config.Config
		err error
	)
	if cfgFile != "" {
		cfg, err = config.Load(cfgFile)
		if err != nil {
			log.Fatalf("Failed to load config: %v", err)
		}
		if !*portable {
			cfg.MergeEnv()
		}
	} else {
		cfg = config.FromEnv()
	}

	if err := cfg.Validate(); err != nil {
		log.Fatalf("Invalid config: %v", err)
	}
	if runtime.GOOS == "windows" && !*portable {
		log.Fatal("The Windows Agent requires portable mode")
	}
	if cfg.XrayMode != config.XrayModeProbe {
		log.Fatalf("Lite probe binary only supports xray_mode=%q (got %q); install full relaydock-agent for Xray management", config.XrayModeProbe, cfg.XrayMode)
	}
	if *portable {
		configurePortableAgent(cfg, cfgFile)
	}
	util.CleanupStaleUpgradeArtifacts()
	setupLiteMemoryLimit()

	client := agent.NewClient(cfg)
	client.SetConfigPath(cfgFile)
	client.SetRPCMux(probehttp.NewProbeMux(cfg.Token, cfg.XrayMode))
	log.Printf("Starting RelayDock monitoring probe %s (%s)", version.Version, version.Edition)

	if *readyFile != "" {
		runPortableClient(client, *readyFile)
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

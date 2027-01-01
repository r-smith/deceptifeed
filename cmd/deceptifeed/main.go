package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/honeypot"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
	"github.com/r-smith/deceptifeed/internal/web"
)

func main() {
	// Parse command line flags.
	configPath := flag.String("config", "config.xml", "Path to the configuration file. It's created if it doesn't exist")
	ver := flag.Bool("version", false, "Output the version number and exit")
	flag.Parse()

	// If the `-version` flag is provided, output the version number and exit.
	if *ver {
		fmt.Println(config.Version)
		return
	}

	// On Windows, this runs until the service is stopped.
	if runService(*configPath) {
		return
	}

	cfg := prepare(*configPath)
	if cfg == nil {
		os.Exit(1)
	}

	// Setup signal context. Note: Graceful shutdown is not yet implemented for
	// the servers. For now, only the threatfeed is saved before exiting.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Start the threatfeed and honeypots.
	run(ctx, cfg)
}

// prepare loads the configuration and gets everything ready to run. It returns
// nil if there's a problem. The reason is logged.
func prepare(configPath string) *config.Config {
	version := ""
	if config.Version != "undefined" {
		version = " v" + config.Version
	}
	console.Info(console.Main, "Starting Deceptifeed%s", version)

	// Show the full path of the configuration file in the log.
	if path, err := filepath.Abs(configPath); err == nil {
		configPath = path
	}

	// Create the configuration file, if needed.
	if _, err := os.Stat(configPath); errors.Is(err, fs.ErrNotExist) {
		if err := config.Create(configPath); err != nil {
			console.Error(console.Cfg, "Couldn't create the config file: %v", err)
			return nil
		}
		console.Info(console.Main, "Created config file '%v'", configPath)
	}

	// Load the configuration.
	console.Info(console.Main, "Using config file '%v'", configPath)
	cfg, err := config.Load(configPath)
	if err != nil {
		console.Errors(console.Cfg, "Problem in the config file: ", err)
		console.Info(console.Main, "Shutting down...")
		return nil
	}

	// Resolve paths and create missing directories.
	if err := cfg.Init(); err != nil {
		console.Error(console.Main, "Couldn't start: %v", err)
		return nil
	}

	// Resolve the system's hostname for identification in logs.
	config.InitHostname()
	return cfg
}

// run spawns the threatfeed and configured honeypot servers, and blocks until
// the program is terminated.
func run(ctx context.Context, cfg *config.Config) {
	// Load the threatfeed before starting the honeypots that report to it.
	feed := threatfeed.NewDB(cfg.ThreatFeed)
	feed.SetAlertRules(cfg.Alerts.Rules)

	// Everything the honeypots log is also shown live in the web UI.
	monitor := logmonitor.New()

	honeypots := honeypot.NewManager(feed, monitor)

	// Start the threatfeed.
	feedStopped := make(chan struct{})
	go func() {
		defer close(feedStopped)
		if cfg.ThreatFeed.Enabled {
			web.Start(cfg, feed, monitor, honeypots)
		}
	}()

	// Start the honeypots. Errors are logged by the manager.
	_ = honeypots.Apply(cfg.Servers)

	// Block until an interrupt signal is received. If no honeypots are running,
	// also stop when the threatfeed does.
	if honeypots.Count() == 0 {
		select {
		case <-feedStopped:
		case <-ctx.Done():
		}
	} else {
		<-ctx.Done()
	}
	console.Info(console.Main, "Shutting down...")

	// Stop the honeypots so nothing new is reported while saving.
	honeypots.StopAll()

	// Save any changes made since the last periodic save.
	feed.Save()
}

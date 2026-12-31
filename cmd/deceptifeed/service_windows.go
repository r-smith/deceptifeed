package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/r-smith/deceptifeed/internal/console"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// serviceName is also the source of the events in the Windows event log.
const serviceName = "Deceptifeed"

// These are the IDs of the events in the Windows event log.
const (
	eventStarted = 1
	eventStopped = 2
	eventWarning = 3
	eventError   = 4
)

// service runs Deceptifeed as a Windows service.
type service struct {
	configPath string
	events     *eventlog.Log
}

// runService checks if Windows started the program as a service. If so, it runs
// until the service is stopped and returns true. Otherwise, it returns false.
func runService(configPath string) bool {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false
	}

	// Services start in the Windows system folder. Use the program's folder for
	// relative paths instead.
	if exe, err := os.Executable(); err == nil {
		_ = os.Chdir(filepath.Dir(exe))
	}

	// A service doesn't have a console, so log problems to the event log.
	events, err := eventlog.Open(serviceName)
	if err != nil {
		events = &eventlog.Log{} // Nothing is logged.
	}
	console.Forward(func(level string, msg string) {
		if level == "WARN" {
			_ = events.Warning(eventWarning, msg)
		} else {
			_ = events.Error(eventError, msg)
		}
	})

	if err := svc.Run(serviceName, service{configPath, events}); err != nil {
		console.Error(console.Main, "Couldn't run as a service: %v", err)
	}
	return true
}

// Execute runs until Windows stops the service. If it returns an exit code other
// than 0, Windows treats it as a failure.
func (s service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (isCustomCode bool, exitCode uint32) {
	status <- svc.Status{State: svc.StartPending}
	cfg := prepare(s.configPath)
	if cfg == nil {
		return true, 1
	}

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = s.events.Info(eventStarted, fmt.Sprintf("Deceptifeed started with config file '%s'.", cfg.FilePath))
		run(ctx, cfg)
		_ = s.events.Info(eventStopped, "Deceptifeed stopped.")
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				stop()
				<-stopped
				return false, 0
			}
		case <-stopped:
			// The threat feed stopped, and there are no honeypots.
			return true, 1
		}
	}
}

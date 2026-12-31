package main

import (
	"context"
	"os"
	"path/filepath"

	"github.com/r-smith/deceptifeed/internal/console"
	"golang.org/x/sys/windows/svc"
)

// service runs Deceptifeed as a Windows service.
type service struct {
	configPath string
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

	if err := svc.Run("Deceptifeed", service{configPath}); err != nil {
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
		run(ctx, cfg)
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

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Loki-616MU/aethermesh/internal/netif"
)

const (
	serviceName = "aethermeshd" // also used by the MSI and Inno Setup installers
	maxLogSize  = 10 << 20
	// The adapter and database can take a moment, above all during boot.
	startHint = 30 * time.Second
)

// runAsService reports whether the process was started by the service control
// manager and, if so, runs until the service is stopped.
func runAsService(args []string) (bool, error) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, err
	}
	return true, svc.Run(serviceName, &service{args: args})
}

type service struct{ args []string }

// Execute implements svc.Handler.
func (s *service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (specific bool, code uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: uint32(startHint.Milliseconds())}
	out := openLog()
	defer out.Close()
	c, warning, err := parseConfig(s.args, out)
	log := newLogger(out, c.verbose)
	if err != nil {
		log.Error("invalid configuration", "err", err)
		return true, 1
	}
	if warning != "" {
		log.Warn(warning)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- serve(ctx, c, log, func() { close(ready) }) }()
	for {
		select {
		case <-ready:
			ready = nil
			status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
		case err := <-done:
			status <- svc.Status{State: svc.StopPending}
			if err != nil {
				log.Error("stopped", "err", err)
				return true, 1 // non-zero makes the recovery actions restart it
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32((shutdownTimeout + 2*httpDrainTimeout).Milliseconds())}
				cancel()
			}
		}
	}
}

// openLog opens the service's log file, keeping one older generation. Services
// have no console, so without it errors would vanish.
func openLog() *os.File {
	path := filepath.Join(defaultStateDir(), "aethermeshd.log")
	if err := ensureStateDir(filepath.Dir(path)); err == nil {
		if st, err := os.Stat(path); err == nil && st.Size() > maxLogSize {
			os.Rename(path, path+".old")
		}
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			return f
		}
	}
	return os.Stderr
}

func installService(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := connectSCM()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		StartType:    mgr.StartAutomatic,
		DisplayName:  "AetherMesh Daemon",
		Description:  "WireGuard overlay, NAT64 and DNS64 for sites with overlapping IPv4 ranges.",
		Dependencies: []string{"Nsi", "Tcpip"},
	}, append([]string{"run"}, args...)...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	if err := errors.Join(
		s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 86400),
		s.SetRecoveryActionsOnNonCrashFailures(true),
	); err != nil {
		return errors.Join(fmt.Errorf("set recovery actions: %w", err), s.Delete())
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("service installed but did not start: %w", err)
	}
	fmt.Println("Service installed and started. Log:", filepath.Join(defaultStateDir(), "aethermeshd.log"))
	return nil
}

func uninstallService() error {
	m, err := connectSCM()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open service: %w", err)
	}
	defer s.Close()
	if err := stopService(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	// Normally already gone; covers a daemon that crashed earlier.
	if err := netif.NewManager().CleanupStale(context.Background()); err != nil {
		return err
	}
	fmt.Println("Service removed. Data kept in", defaultStateDir())
	return nil
}

func stopService(s *mgr.Service) error {
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stop service: %w", err)
	}
	for deadline := time.Now().Add(shutdownTimeout + 15*time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("query service: %w", err)
		}
		if st.State == svc.Stopped {
			return nil
		}
	}
	return errors.New("service did not stop in time")
}

func connectSCM() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errors.New("managing the service needs an elevated (Administrator) prompt")
	}
	return m, err
}

func defaultStateDir() string {
	if windows.GetCurrentProcessToken().IsElevated() {
		if dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil {
			return filepath.Join(dir, "AetherMesh")
		}
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "AetherMesh")
	}
	return "."
}

// ensureStateDir creates dir. The shared default directory is also restricted
// to SYSTEM and Administrators, because %ProgramData% lets any local user
// create subdirectories and so plant a key or database for the service.
func ensureStateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() || dir != defaultStateDir() {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}

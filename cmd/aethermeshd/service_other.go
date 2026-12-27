//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
)

var errNoService = errors.New("install and uninstall manage the Windows service; on Linux use the package's systemd unit")

func runAsService([]string) (bool, error) { return false, nil }
func installService([]string) error       { return errNoService }
func uninstallService() error             { return errNoService }

func defaultStateDir() string {
	if os.Geteuid() == 0 {
		return "/var/lib/aethermesh"
	}
	if dir := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "aethermesh")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "state", "aethermesh")
	}
	return "."
}

func ensureStateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

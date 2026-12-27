// Command aethermeshd is the AetherMesh daemon: WireGuard overlay, NAT64/CLAT,
// DNS64, control API and dashboard.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

var version = "dev"

const usageHeader = `Usage: aethermeshd [run|install|uninstall|version] [flags]

  run        run in the foreground, or as a service when started by one (default)
  install    register as an automatic Windows service with the given flags
  uninstall  stop and remove the Windows service

Flags:
`

func main() {
	err := dispatch(os.Args[1:])
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "aethermeshd:", err)
		os.Exit(1)
	}
}

func dispatch(args []string) error {
	command := "run"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		command, args = args[0], args[1:]
	}
	switch command {
	case "run":
		if handled, err := runAsService(args); handled {
			return err
		}
		return runForeground(args)
	case "install":
		// Catch mistakes now instead of in a service that fails to start.
		if _, _, err := parseConfig(args, os.Stderr); err != nil {
			return err
		}
		return installService(args)
	case "uninstall":
		return uninstallService()
	case "version":
		fmt.Println(version)
		return nil
	case "help":
		fmt.Fprint(os.Stderr, usageHeader)
		new(config).flags(os.Stderr).PrintDefaults()
		return nil
	}
	return fmt.Errorf("unknown command %q (want run, install, uninstall or version)", command)
}

func runForeground(args []string) error {
	c, warning, err := parseConfig(args, os.Stderr)
	if err != nil {
		return err
	}
	log := newLogger(os.Stderr, c.verbose)
	if warning != "" {
		log.Warn(warning)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A second signal kills the process if cleanup hangs.
	context.AfterFunc(ctx, stop)
	return serve(ctx, c, log, func() {})
}

func newLogger(w *os.File, verbose bool) *slog.Logger {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}

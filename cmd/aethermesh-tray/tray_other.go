//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"github.com/godbus/dbus/v5"

	"github.com/Loki-616MU/aethermesh/cmd/internal/api"
)

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "aethermesh-tray:", err)
	os.Exit(1)
}

func run(ctx context.Context, client *api.Client, watch bool) error {
	if !watch {
		if _, err := client.Health(ctx); err != nil {
			return err
		}
		opener := "xdg-open"
		if runtime.GOOS == "darwin" {
			opener = "open"
		}
		if err := exec.CommandContext(ctx, opener, client.URL()).Run(); err != nil {
			return fmt.Errorf("open %s: %w", client.URL(), err)
		}
		return nil
	}
	bus, err := dbus.ConnectSessionBus(dbus.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("desktop notifications: %w", err)
	}
	defer bus.Close()
	watchHealth(ctx, client, pollInterval, func(s state, alert bool) {
		fmt.Println(s.text)
		if !alert {
			return
		}
		if err := notify(ctx, bus, s); err != nil {
			fmt.Fprintln(os.Stderr, "aethermesh-tray: notify:", err)
		}
	})
	return nil
}

// notify follows the freedesktop.org Desktop Notifications specification.
func notify(ctx context.Context, bus *dbus.Conn, s state) error {
	icon, urgency := "network-vpn", byte(1)
	if s.health != healthy {
		icon, urgency = "dialog-warning", 2
	}
	hints := map[string]dbus.Variant{"urgency": dbus.MakeVariant(urgency)}
	return bus.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications").
		CallWithContext(ctx, "org.freedesktop.Notifications.Notify", 0,
			"AetherMesh", uint32(0), icon, "AetherMesh", s.text, []string{}, hints, int32(-1)).Err
}

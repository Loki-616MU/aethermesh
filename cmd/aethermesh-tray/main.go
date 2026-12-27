// Command aethermesh-tray is the desktop companion of aethermeshd. On Windows
// it is a notification-area icon; build it with -ldflags=-H=windowsgui. On
// other systems it opens the dashboard, or with --watch raises desktop
// notifications when the mesh's health changes.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/Loki-616MU/aethermesh/cmd/internal/api"
)

const (
	pollInterval = 10 * time.Second
	pollTimeout  = 5 * time.Second
)

var version = "dev"

func main() {
	url := flag.String("api", api.URLFromEnv(), "aethermeshd address")
	watch := flag.Bool("watch", false, "keep running and notify on health changes (always on in Windows)")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	client, err := api.New(*url)
	if err != nil {
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, client, *watch); err != nil {
		fatal(err)
	}
}

type health int

const (
	healthy health = iota
	degraded
	offline
)

// state is what the user is shown.
type state struct {
	health health
	text   string
}

func check(ctx context.Context, client *api.Client) state {
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	s, err := client.Summary(ctx)
	switch {
	case err != nil:
		return state{offline, "Daemon not reachable"}
	case s.Degraded():
		return state{degraded, s.String()}
	}
	return state{healthy, s.String()}
}

// watchHealth reports the state now and on every change until ctx ends.
// alert is set when the health itself changed, not only the numbers.
func watchHealth(ctx context.Context, client *api.Client, interval time.Duration, report func(s state, alert bool)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var last *state
	for {
		s := check(ctx, client)
		if ctx.Err() != nil {
			return
		}
		if last == nil || *last != s {
			report(s, last != nil && last.health != s.health)
			last = &s
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

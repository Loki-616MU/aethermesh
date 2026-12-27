//go:build !linux

package nat64

import (
	"errors"
	"log/slog"
)

// NewJool reports that Jool, a Linux kernel module, is unavailable.
func NewJool(string, *slog.Logger) (Backend, error) {
	return nil, errors.New("nat64: --dataplane=jool is only available on Linux")
}

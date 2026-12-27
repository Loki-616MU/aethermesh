//go:build !linux && !windows

package netif

import "context"

type unsupportedManager struct{}

func newManager() Manager { return unsupportedManager{} }

func (unsupportedManager) Create(context.Context, string, int) (Device, error) {
	return nil, ErrUnsupported
}

func (unsupportedManager) CleanupStale(context.Context) error { return nil }

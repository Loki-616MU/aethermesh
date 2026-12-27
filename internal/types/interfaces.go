package types

import "context"

// DataPlaneApplier applies desired tunnel, NAT64, and DNS64 configuration on the host OS.
type DataPlaneApplier interface {
	ApplyConfig(ctx context.Context, cfg DataPlaneConfig) error
	ProbePeer(ctx context.Context, peerULA string) (rttMs float64, err error)
	HandshakeAge(ctx context.Context, pubKey string) (seconds float64, ok bool, err error)
	Teardown(ctx context.Context) error
}

// EventPublisher emits control-plane or reconciler events to persistent storage and SSE subscribers.
type EventPublisher interface {
	PublishEvent(severity EventSeverity, component, message string)
}

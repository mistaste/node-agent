package topology

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
)

// NewRelayCompanionApplier owns only a TCP SNI listener. It cannot create keys,
// alter WireGuard, forwarding, routes or Docker.
// Use a separate controller identity and state directory from the host's exit.
func NewRelayCompanionApplier(root string) (*Applier, error) {
	a, err := NewApplier(root)
	if err == nil {
		if err := os.MkdirAll(a.root, 0700); err != nil {
			return nil, err
		}
		a.relayCompanion = true
		a.relayProxy.listenAddress = ":443"
	}
	return a, err
}

func validateRelayCompanion(state DesiredState) error {
	if err := Validate(state); err != nil {
		return err
	}
	if state.Role != RoleRelay || state.Backbone != nil || len(state.ExitProbes) != 0 {
		return ErrUnsafeDesiredState
	}
	if state.Enabled && (state.Relay == nil || !state.Relay.TCPEnabled || state.Relay.UDPEnabled || len(state.Relay.Targets) == 0) {
		return ErrUnsafeDesiredState
	}
	return nil
}

func (a *Applier) applyRelayCompanion(ctx context.Context, next DesiredState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateRelayCompanion(next); err != nil {
		return err
	}
	previous, err := a.loadState()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if previous.Role != "" {
		if err := validateRelayCompanion(previous); err != nil {
			return err
		}
		if previous.Revision > next.Revision {
			return ErrUnsafeDesiredState
		}
		if previous.Revision == next.Revision {
			oldJSON, _ := json.Marshal(previous)
			newJSON, _ := json.Marshal(next)
			if !bytes.Equal(oldJSON, newJSON) {
				return ErrUnsafeDesiredState
			}
		}
	}
	// Binding the actual public port prevents taking over any existing listener.
	if err := a.reconcileRelayRuntime(next); err != nil {
		return err
	}
	if err := a.saveState(next); err != nil {
		return errors.Join(err, a.reconcileRelayRuntime(previous))
	}
	return nil
}

func (a *Applier) removeRelayCompanion(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	previous, err := a.loadState()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if previous.Role != "" {
		if err := validateRelayCompanion(previous); err != nil {
			return err
		}
	}
	if err := a.relayProxy.Close(); err != nil {
		return err
	}
	return a.saveState(DesiredState{SchemaVersion: SchemaVersion, Revision: 1})
}

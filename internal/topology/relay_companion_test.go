package topology

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

type forbiddenCompanionRunner struct{ t *testing.T }

func (r forbiddenCompanionRunner) Run(context.Context, []byte, string, ...string) error {
	r.t.Fatal("companion attempted to mutate host networking")
	return nil
}
func (r forbiddenCompanionRunner) Output(context.Context, string, ...string) ([]byte, error) {
	r.t.Fatal("companion attempted to inspect host networking")
	return nil, nil
}
func companionFixture(t *testing.T) (*Applier, DesiredState) {
	t.Helper()
	a, err := NewRelayCompanionApplier(filepath.Join(t.TempDir(), "fresh-state"))
	if err != nil {
		t.Fatal(err)
	}
	if a.relayProxy.listenAddress != ":443" {
		t.Fatal("companion must bind the real public port without DNAT")
	}
	a.relayProxy.listenAddress = "127.0.0.1:0"
	a.runner = forbiddenCompanionRunner{t}
	t.Cleanup(func() { _ = a.relayProxy.Close() })
	return a, DesiredState{SchemaVersion: 1, Revision: 3, Role: RoleRelay, Enabled: true, Relay: &Relay{
		IngressAddress: mustAddr("93.184.216.34"), IngressPort: 443, TCPEnabled: true,
		Targets: []RelayTarget{{ServerName: "a.example.com", IngressAddress: mustAddr("93.184.216.34"), IngressPort: 443}},
	}}
}

func TestRelayCompanionNeverOwnsHostNetworkOrKeys(t *testing.T) {
	a, state := companionFixture(t)
	ctx := context.Background()
	if _, err := a.PublicKey(); !errors.Is(err, ErrUnsafeDesiredState) {
		t.Fatalf("companion generated a WireGuard identity: %v", err)
	}
	for _, role := range []Role{RoleIngress, RoleExit} {
		if err := a.Apply(ctx, backboneState(role)); err == nil {
			t.Fatalf("accepted role %s", role)
		}
	}
	if err := a.Apply(ctx, state); err != nil {
		t.Fatal(err)
	}
	if a.relayProxy.ln == nil {
		t.Fatal("listener not started")
	}
	for _, name := range []string{"wireguard.key", "wireguard.raw"} {
		if _, err := os.Stat(filepath.Join(a.root, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected key %s", name)
		}
	}
	if err := a.RemoveUnassigned(ctx); err != nil {
		t.Fatal(err)
	}
	if a.relayProxy.ln != nil {
		t.Fatal("unassignment left public listener open")
	}
}

func TestRelayCompanionRejectsUnsafeTransitionsAndOccupiedListener(t *testing.T) {
	a, state := companionFixture(t)
	ctx := context.Background()
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	a.relayProxy.listenAddress = occupied.Addr().String()
	if err := a.Apply(ctx, state); err == nil {
		t.Fatal("accepted another service's port")
	}
	if _, err := a.loadState(); !os.IsNotExist(err) {
		t.Fatal("published state despite listener conflict")
	}
	a.relayProxy.listenAddress = "127.0.0.1:0"
	if err := a.Apply(ctx, state); err != nil {
		t.Fatal(err)
	}
	old := state
	old.Revision--
	if err := a.Apply(ctx, old); !errors.Is(err, ErrUnsafeDesiredState) {
		t.Fatalf("accepted rollback: %v", err)
	}
	changed := state
	changed.Enabled = false
	changed.Relay = nil
	if err := a.Apply(ctx, changed); !errors.Is(err, ErrUnsafeDesiredState) {
		t.Fatalf("accepted same-revision mutation: %v", err)
	}
	changed.Revision++
	if err := a.Apply(ctx, changed); err != nil {
		t.Fatal(err)
	}
	if a.relayProxy.ln != nil {
		t.Fatal("disable left listener open")
	}
}

func TestRelayCompanionRejectsUDPAndForeignDurableState(t *testing.T) {
	a, state := companionFixture(t)
	state.Relay.UDPEnabled = true
	if err := a.Apply(context.Background(), state); err == nil {
		t.Fatal("accepted UDP forwarding")
	}
	state.Relay.UDPEnabled = false
	if err := a.saveState(backboneState(RoleExit)); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(context.Background(), state); err == nil {
		t.Fatal("accepted an exit's state directory")
	}
	if err := a.RemoveUnassigned(context.Background()); err == nil {
		t.Fatal("unassignment overwrote an exit's state directory")
	}
}

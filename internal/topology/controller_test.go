package topology

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTopologyControllerUsesBoundedHTTP11Transport(t *testing.T) {
	client := newTopologyHTTPClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.Transport)
	}
	if transport.ForceAttemptHTTP2 {
		t.Fatal("topology transport force-enables HTTP/2")
	}
	if transport.TLSNextProto == nil || len(transport.TLSNextProto) != 0 {
		t.Fatalf("TLSNextProto = %#v, want explicit empty map", transport.TLSNextProto)
	}
	if transport.TLSClientConfig == nil || len(transport.TLSClientConfig.NextProtos) != 1 || transport.TLSClientConfig.NextProtos[0] != "http/1.1" {
		t.Fatalf("ALPN = %#v, want only http/1.1", transport.TLSClientConfig)
	}
	if transport.ResponseHeaderTimeout != 6*time.Second || transport.IdleConnTimeout != 45*time.Second || client.Timeout != 12*time.Second {
		t.Fatalf("timeouts = header %s idle %s client %s", transport.ResponseHeaderTimeout, transport.IdleConnTimeout, client.Timeout)
	}
}

const testServiceToken = "service-token-for-topology-tests"
const testNodeSecret = "0123456789abcdef0123456789abcdef"

func testController(t *testing.T, handler http.Handler) (*Controller, *recordingRunner) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	runner := &recordingRunner{}
	applier, err := NewApplier(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	applier.runner = runner
	controller, err := NewController(server.URL, testServiceToken, testNodeSecret, time.Minute, applier)
	if err != nil {
		t.Fatal(err)
	}
	controller.http = server.Client()
	return controller, runner
}

func requireNodeAuth(t *testing.T, request *http.Request) {
	t.Helper()
	if request.Header.Get("X-Service-Token") != testServiceToken ||
		request.Header.Get("X-Node-Secret") != testNodeSecret {
		t.Fatal("node topology request omitted controller credentials")
	}
}

func TestControllerCleansUnassignedNodeWithoutInvalidReport(t *testing.T) {
	var reports atomic.Int32
	controller, _ := testController(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requireNodeAuth(t, request)
		if request.Method == http.MethodPost {
			reports.Add(1)
		}
		_ = json.NewEncoder(response).Encode(DesiredState{SchemaVersion: 1, Revision: 1})
	}))
	if err := controller.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reports.Load() != 0 {
		t.Fatal("unassigned node emitted a role-less observed report")
	}
}

func TestControllerCleansUnassignedNodeAfterHigherStoredRevision(t *testing.T) {
	var reports atomic.Int32
	controller, runner := testController(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requireNodeAuth(t, request)
		if request.Method == http.MethodPost {
			reports.Add(1)
		}
		_ = json.NewEncoder(response).Encode(DesiredState{SchemaVersion: 1, Revision: 1})
	}))
	state := backboneState(RoleIngress)
	state.Revision = 8
	if err := controller.applier.Apply(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	runner.commands = nil
	if err := controller.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reports.Load() != 0 {
		t.Fatal("unassigned node emitted a role-less observed report")
	}
	removed := false
	for _, command := range runner.commands {
		if command.name == "ip" && strings.Join(command.args, " ") == "link del dev gxwg0" {
			removed = true
		}
	}
	if !removed {
		t.Fatalf("higher-revision live topology survived unassignment: %#v", runner.commands)
	}
}

func TestControllerReportsAppliedRelayRevision(t *testing.T) {
	state := DesiredState{SchemaVersion: 1, Revision: 7, Role: RoleRelay, Enabled: true, Relay: &Relay{IngressAddress: netip.MustParseAddr("93.184.216.34"), IngressPort: 443, TCPEnabled: true}}
	var reported NodeReport
	controller, _ := testController(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requireNodeAuth(t, request)
		if request.Method == http.MethodGet {
			_ = json.NewEncoder(response).Encode(state)
			return
		}
		if err := json.NewDecoder(request.Body).Decode(&reported); err != nil {
			t.Fatal(err)
		}
		response.WriteHeader(http.StatusOK)
	}))
	if err := controller.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reported.Role != string(RoleRelay) || reported.ObservedRevision != 7 || reported.Status != "applied" {
		t.Fatalf("unexpected observed report: %+v", reported)
	}
}

func TestCompanionShutdownWithdrawsOnlyItsOwnIdentity(t *testing.T) {
	a, state := companionFixture(t)
	var reported NodeReport
	controller, _ := testController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireNodeAuth(t, r)
		if err := json.NewDecoder(r.Body).Decode(&reported); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	if err := controller.StopRelayCompanion(context.Background()); err != ErrUnsafeDesiredState {
		t.Fatalf("ordinary applier accepted companion withdrawal: %v", err)
	}
	controller.applier = a
	if err := a.Apply(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	if err := controller.StopRelayCompanion(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reported.Role != "relay" || reported.Status != "disabled" || reported.ObservedRevision != state.Revision || a.relayProxy.ln != nil {
		t.Fatalf("bad shutdown withdrawal: %+v", reported)
	}
}

package hardquota

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestOfflineCreditSurvivesOnlyOutageAndCannotBeRecreatedOnRestart(t *testing.T) {
	for _, status := range []int{503, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var failed atomic.Bool
			var calls atomic.Int64
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if failed.Load() {
					w.WriteHeader(status)
					return
				}
				var body map[string]any
				json.NewDecoder(r.Body).Decode(&body)
				if body["offline_window_ms"] != float64(86400000) {
					t.Error("offline window missing")
				}
				body["bytes"] = 100
				body["valid_for_ms"] = 86400000
				body["expires_at"] = time.Now().Add(24 * time.Hour)
				body["settlement_version"] = 1
				json.NewEncoder(w).Encode(body)
			}))
			defer server.Close()
			makeBroker := func() *Broker {
				b, _ := New(server.URL, "01234567890123456789012345678901", "token")
				b.client = server.Client()
				b.SetOfflineWindowMillis(86400000)
				return b
			}
			b := makeBroker()
			const id = "00000000-0000-4000-8000-000000000001"
			if n, err := b.Allocate(context.Background(), id, 80, false); n != 80 || err != nil {
				t.Fatal(n, err)
			}
			failed.Store(true)
			n, err := b.Allocate(context.Background(), id, 30, false)
			if status == 503 {
				if n != 20 || err != nil {
					t.Fatal("paid credit lost on outage", n, err)
				}
			} else {
				if n != 0 || err == nil {
					t.Fatal("confirmed denial ignored", n, err)
				}
			}
			if n, err = b.Allocate(context.Background(), id, 1, false); n != 0 || err == nil {
				t.Fatal("spent credit renewed", n, err)
			}
			if n, err = makeBroker().Allocate(context.Background(), id, 1, false); n != 0 || err == nil {
				t.Fatal("restart recreated credit", n, err)
			}
		})
	}
}
func TestOfflineCreditExpiresAndLegacyBrokerRejectsLongLease(t *testing.T) {
	for _, window := range []int64{0, 86400000} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			body["valid_for_ms"] = 86400000
			body["expires_at"] = time.Now().Add(24 * time.Hour)
			body["settlement_version"] = 1
			json.NewEncoder(w).Encode(body)
		}))
		b, _ := New(server.URL, "01234567890123456789012345678901", "token")
		b.client = server.Client()
		b.SetOfflineWindowMillis(window)
		const id = "00000000-0000-4000-8000-000000000001"
		_, err := b.Allocate(context.Background(), id, 1, false)
		if (err == nil) != (window > 0) {
			t.Fatal("wrong lease protocol accepted", err)
		}
		if window > 0 {
			for i := range b.credits[id].parts {
				b.credits[id].parts[i].deadline = time.Now().Add(-time.Second)
			}
		}
		server.Close()
		if n, err := b.Allocate(context.Background(), id, 1, false); n != 0 || err == nil {
			t.Fatal("expired lease forwarded traffic")
		}
	}
}

func TestOfflineAuthorizationRevokesPrepaidCreditWithoutRefill(t *testing.T) {
	var denied atomic.Bool
	var checks atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/internal/node/traffic/authorize" {
			checks.Add(1)
			if denied.Load() {
				w.WriteHeader(403)
			} else {
				w.WriteHeader(503)
			}
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		body["valid_for_ms"] = 86400000
		body["expires_at"] = time.Now().Add(24 * time.Hour)
		body["settlement_version"] = 1
		json.NewEncoder(w).Encode(body)
	}))
	defer server.Close()
	b, _ := New(server.URL, "01234567890123456789012345678901", "token")
	b.client = server.Client()
	b.SetOfflineWindowMillis(86400000)
	const id = "00000000-0000-4000-8000-000000000001"
	if _, err := b.Allocate(context.Background(), id, 1, false); err != nil {
		t.Fatal(err)
	}
	b.credits[id].lastValidated = time.Now().Add(-31 * time.Second)
	if n, err := b.Allocate(context.Background(), id, 1, false); n != 1 || err != nil {
		t.Fatal("outage revoked paid credit", n, err)
	}
	denied.Store(true)
	b.credits[id].lastValidated = time.Now().Add(-31 * time.Second)
	if n, err := b.Allocate(context.Background(), id, 1, false); n != 0 || err == nil {
		t.Fatal("withdrawn identity spent cached credit", n, err)
	}
	if checks.Load() != 2 {
		t.Fatal("authorization not refreshed")
	}
}

func TestOfflinePrepareRequiresLongUsablePoolAndIssuesNoTraffic(t *testing.T) {
	for _, millis := range []int64{5000, 86400000} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			body["valid_for_ms"] = millis
			body["expires_at"] = time.Now().Add(time.Duration(millis) * time.Millisecond)
			body["settlement_version"] = 1
			json.NewEncoder(w).Encode(body)
		}))
		b, _ := New(server.URL, "01234567890123456789012345678901", "token")
		b.client = server.Client()
		b.SetOfflineWindowMillis(86400000)
		const id = "00000000-0000-4000-8000-000000000001"
		amount, ttl, err := b.Prepare(context.Background(), id)
		if millis == 5000 {
			if err == nil {
				t.Fatal("legacy lease certified offline readiness")
			}
		} else {
			if err != nil || amount != maxBatch || ttl <= 30000 || ttl > 86400000 {
				t.Fatal("bad prepared pool", amount, ttl, err)
			}
			if b.credits[id].remaining != maxBatch {
				t.Fatal("preparation issued traffic")
			}
			server.Close()
			if n, err := b.Allocate(context.Background(), id, 65536, false); n != 65536 || err != nil {
				t.Fatal("prepared pool unavailable during outage", n, err)
			}
		}
		server.Close()
	}
}

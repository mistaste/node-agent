package api

import (
	"context"
	"encoding/binary"
	"github.com/guardex/node-agent/internal/config"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type quotaInventory struct{ ids []string }

func (q quotaInventory) SyncOnce(context.Context) error { return nil }
func (q quotaInventory) IsNaiveTag(string) bool         { return false }
func (q quotaInventory) UUIDs() []string                { return q.ids }
func TestOfflinePreparationRequiresExistingCredentialAndPrivateBroker(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	dir, err := os.MkdirTemp("/tmp", "gx-offline-quota-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "quota.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("GUARDEX_HARD_QUOTA_SOCKET", path)
	done := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		var frame [42]byte
		_, e = io.ReadFull(c, frame[:])
		if e == nil && (string(frame[:36]) != id || frame[36] != 2 || frame[37] != 0 || binary.BigEndian.Uint32(frame[38:]) != 0) {
			e = io.ErrUnexpectedEOF
		}
		if e == nil {
			_, e = c.Write([]byte{1, 0, 16, 0, 0, 0, 1, 0, 0})
		}
		done <- e
	}()
	h := handlers{cfg: &config.Config{HardQuotaRequired: true, OfflineQuotaEnabled: true}, reconciler: quotaInventory{[]string{id}}}
	invoke := func(body string) int {
		w := httptest.NewRecorder()
		h.prepareOfflineQuota(w, httptest.NewRequest("POST", "/v1/offline/quota/prepare", strings.NewReader(body)))
		return w.Code
	}
	if code := invoke(`{"uuid":"00000000-0000-4000-8000-000000000002"}`); code != 403 {
		t.Fatal(code)
	}
	if code := invoke(`{"uuid":"` + id + `"}`); code != 200 {
		t.Fatal(code)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	h.cfg.OfflineQuotaEnabled = false
	if code := invoke(`{"uuid":"` + id + `"}`); code != 409 {
		t.Fatal(code)
	}
}

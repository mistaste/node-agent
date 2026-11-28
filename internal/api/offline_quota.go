package api

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Management-authenticated prewarming is limited to an identity already in
// this node's reconciled inventory. It cannot create a user or a quota budget.
func (h *handlers) prepareOfflineQuota(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.OfflineQuotaEnabled || !h.cfg.HardQuotaRequired {
		writeJSON(w, 409, map[string]string{"error": "offline quota unavailable"})
		return
	}
	inventory, ok := h.reconciler.(interface{ UUIDs() []string })
	var req struct {
		UUID string `json:"uuid"`
	}
	if !ok || json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req) != nil || len(req.UUID) != 36 {
		writeJSON(w, 400, map[string]string{"error": "invalid identity"})
		return
	}
	known := false
	for _, id := range inventory.UUIDs() {
		if strings.EqualFold(id, req.UUID) {
			known = true
			break
		}
	}
	if !known {
		writeJSON(w, 403, map[string]string{"error": "identity not provisioned"})
		return
	}
	path := os.Getenv("GUARDEX_HARD_QUOTA_SOCKET")
	if !filepath.IsAbs(path) {
		writeJSON(w, 503, map[string]string{"error": "quota unavailable"})
		return
	}
	var dial net.Dialer
	conn, err := dial.DialContext(r.Context(), "unix", path)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "quota unavailable"})
		return
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	if until, ok := r.Context().Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	conn.SetDeadline(deadline)
	var frame [42]byte
	copy(frame[:36], strings.ToLower(req.UUID))
	// Versioned prewarm opcode: an old or non-opted-in broker must reject it.
	frame[36] = 2
	// No traffic bytes are issued by this management operation.
	if _, err = conn.Write(frame[:]); err != nil {
		writeJSON(w, 503, map[string]string{"error": "quota unavailable"})
		return
	}
	var reply [9]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil || reply[0] != 1 || binary.BigEndian.Uint32(reply[1:5]) < 1<<20 || binary.BigEndian.Uint32(reply[5:]) <= 30000 || binary.BigEndian.Uint32(reply[5:]) > 86400000 {
		writeJSON(w, 503, map[string]string{"error": "quota unavailable"})
		return
	}
	writeJSON(w, 200, map[string]any{"prepared": true, "valid_for_ms": binary.BigEndian.Uint32(reply[5:])})
}

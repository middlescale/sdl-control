package handlers

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sdl-control/config"
	"sdl-control/control"
)

func TestAdminHTTPAuthRejectsMissingToken(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/admin/v1/list_devices?user_id=u1", nil)
	rr := httptest.NewRecorder()
	adminHTTPAuth("secret", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
}

func TestAdminHTTPAuthRejectsWrongToken(t *testing.T) {
	for _, header := range []string{"Bearer secrex", "Bearer secret-extra", "Basic secret"} {
		req := httptest.NewRequest(http.MethodGet, "/admin/v1/version", nil)
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		adminHTTPAuth("secret", adminHTTPHandler(nil, "test-version")).ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("incorrect credentials returned status %d", rec.Code)
		}
	}
}

func TestAdminHTTPListenPolicy(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		if _, err := resolveAdminHTTPAddr(addr, false); err != nil {
			t.Errorf("loopback address %s rejected: %v", addr, err)
		}
	}
	for _, addr := range []string{":0", "0.0.0.0:0", "[::]:0", "192.0.2.1:0"} {
		if _, err := resolveAdminHTTPAddr(addr, false); err == nil {
			t.Errorf("non-loopback address %s accepted without opt-in", addr)
		}
		if _, err := resolveAdminHTTPAddr(addr, true); err != nil {
			t.Errorf("explicit opt-in rejected %s: %v", addr, err)
		}
	}
}

func TestAdminHTTPPostBodyLimits(t *testing.T) {
	bodyAtLimit := "{}" + strings.Repeat(" ", maxAdminHTTPRequestBytes-2)
	for _, tc := range []struct {
		name    string
		body    string
		chunked bool
		status  int
	}{
		{"empty", "", false, http.StatusOK},
		{"at limit", bodyAtLimit, true, http.StatusOK},
		{"known oversized length", bodyAtLimit + " ", false, http.StatusRequestEntityTooLarge},
		{"chunked oversized after valid JSON", bodyAtLimit + " ", true, http.StatusRequestEntityTooLarge},
		{"trailing value", "{} {}", false, http.StatusBadRequest},
		{"excessive operation timeout", `{"timeout_sec":31}`, false, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/admin/v1/version", strings.NewReader(tc.body))
			if tc.chunked {
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
			}
			rec := httptest.NewRecorder()
			adminHTTPHandler(nil, "test-version").ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("expected %d, got %d: %s", tc.status, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestAdminHTTPListDevices(t *testing.T) {
	ctrl := newTestController(t)
	userID := "user-" + filepath.Base(t.TempDir()) + "-" + strings.ReplaceAll(time.Now().UTC().Format("150405.000000000"), ".", "")
	user, err := ctrl.UMCreateUserWithID(userID, "sales", "ms.net")
	if err != nil {
		t.Fatalf("create user failed: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/admin/v1/list_devices?user_id="+user.UserID, nil)
	req.Header.Set("Authorization", "Bearer secret")
	rr := httptest.NewRecorder()
	adminHTTPAuth("secret", adminHTTPHandler(ctrl, "test-version")).ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"ok":true`) {
		t.Fatalf("expected ok response, got %s", rr.Body.String())
	}
}

func TestAdminHTTPListUsersWithIDFilter(t *testing.T) {
	ctrl := newTestController(t)
	for _, userID := range []string{"sdl-alpha", "sdl-beta", "admin-1"} {
		if _, err := ctrl.UMCreateUserWithID(userID, "sales", "ms.net"); err != nil {
			t.Fatalf("create user %s failed: %v", userID, err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/v1/list_users?id=sdl-%3Feta", nil)
	rec := httptest.NewRecorder()
	adminHTTPHandler(ctrl, "test-version").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
	}
	var resp adminResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || len(resp.Users) != 1 || resp.Users[0].UserID != "sdl-beta" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestAdminHTTPVersion(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/admin/v1/version", nil)
	rec := httptest.NewRecorder()
	adminHTTPHandler(nil, "0.7.3-test").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
	}
	var resp adminResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.Version != "0.7.3-test" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestAdminUnixVersion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socketPath := filepath.Join(newAdminTestSocketDir(t), "admin.sock")
	if err := StartAdminUnixServer(ctx, nil, socketPath, "0.7.3-test"); err != nil {
		t.Fatalf("start admin unix server: %v", err)
	}
	conn, err := net.DialTimeout("unix", socketPath, time.Second)
	if err != nil {
		t.Fatalf("dial admin unix socket: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(`{"action":"version"}` + "\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	var resp adminResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.Version != "0.7.3-test" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func newTestController(t *testing.T) *control.Controller {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("mkdir data dir failed: %v", err)
	}
	cfgJSON := `{
		"default_domain":"ms.net",
		"default_gateway_id":"default",
		"gateway_ticket_secret":"test-secret",
		"listen_addr":":443",
		"admin_http_addr":"127.0.0.1:8081",
		"admin_http_token":"secret",
		"domains":{"ms.net":{"groups":{"sales":{"gateway":"10.26.0.1","netmask":"255.255.255.0","dns_service_ip":"10.26.0.53"}}}}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o644); err != nil {
		t.Fatalf("write config failed: %v", err)
	}
	testSnapshot, err := os.ReadFile(filepath.Join("testdata", "um.json"))
	if err != nil {
		t.Fatalf("read test um snapshot failed: %v", err)
	}
	umPath := filepath.Join(dataDir, "um.json")
	if err := os.WriteFile(umPath, testSnapshot, 0o644); err != nil {
		t.Fatalf("write test um snapshot failed: %v", err)
	}
	t.Setenv("UM_STORE_JSON_PATH", umPath)
	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("load config failed: %v", err)
	}
	ctrl, err := control.NewController(cfg, nil)
	if err != nil {
		t.Fatalf("new controller failed: %v", err)
	}
	t.Cleanup(func() {
		ctrl.Stop()
		_ = context.Background()
	})
	return ctrl
}

func TestAdminHTTPReadyz(t *testing.T) {
	ctrl := newTestController(t)
	h := readyzHandler(ctrl)

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "ok" {
		t.Fatalf("expected body ok, got %q", rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control=no-store, got %q", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("expected text/plain Content-Type, got %q", got)
	}

	headReq := httptest.NewRequest(http.MethodHead, "/readyz", nil)
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("expected 200 empty body on HEAD, got %d len=%d", headRec.Code, headRec.Body.Len())
	}

	postReq := httptest.NewRequest(http.MethodPost, "/readyz", nil)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST, got %d", postRec.Code)
	}
}

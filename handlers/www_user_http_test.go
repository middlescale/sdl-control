package handlers

import (
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"

	"sdl-control/config"
	"sdl-control/control"
	"sdl-control/control/store"
)

const wwwTestToken = "independent-www-token-for-testing-only"

func callWWWUserAPI(h http.Handler, method, path, body, peer, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = peer + ":1234"
	req.Header.Set("X-Forwarded-For", "10.0.0.2")
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestWWWUserHTTPBoundary(t *testing.T) {
	h := wwwUserHTTPHandler(nil, nil, netip.MustParseAddr("10.0.0.2"), wwwTestToken)
	for _, tt := range []struct {
		name, method, path, body, peer, token string
		want                                  int
	}{
		{"forwarded IP ignored", "POST", "/www/v1/lookup", "{}", "10.0.0.3", wwwTestToken, 403},
		{"wrong token", "POST", "/www/v1/lookup", "{}", "10.0.0.2", "admin-token", 401},
		{"admin path absent", "GET", "/admin/v1/version", "", "10.0.0.2", wwwTestToken, 404},
		{"no GET identity queries", "GET", "/www/v1/lookup", "", "10.0.0.2", wwwTestToken, 405},
		{"reject oversized", "POST", "/www/v1/lookup", strings.Repeat(" ", 8193), "10.0.0.2", wwwTestToken, 413},
		{"reject supplied group", "POST", "/www/v1/register", `{"provider":"google","subject":"x","email":"x@example.com","group":"admins"}`, "10.0.0.2", wwwTestToken, 400},
		{"Microsoft is login only", "POST", "/www/v1/register", `{"provider":"microsoft","subject":"x","email":"x@example.com"}`, "10.0.0.2", wwwTestToken, 400},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if w := callWWWUserAPI(h, tt.method, tt.path, tt.body, tt.peer, tt.token); w.Code != tt.want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tt.want, w.Body)
			}
		})
	}
}

// Supply a disposable, empty PostgreSQL database to exercise the existing tables.
func TestWWWUserAPIWithPostgres(t *testing.T) {
	dsn := os.Getenv("SDL_TEST_WWW_POSTGRES_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL via SDL_TEST_WWW_POSTGRES_URL")
	}
	s, err := store.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.ApplyMigrations(); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO users (id,email,display_name) VALUES ('legacy','legacy@example.com','Legacy')`,
		`INSERT INTO oauth_identities (provider,provider_subject,user_id) VALUES ('microsoft','legacy-subject','legacy')`,
		`INSERT INTO sdl_accounts (user_id,sdl_user_id,group_name) VALUES ('legacy','sdl-legacy','user.ms.net')`,
	} {
		if _, err := s.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GATEWAY_STORE_JSON_PATH", t.TempDir()+"/gateways.json")
	t.Setenv("DEBUG_COLLECT_DIR", t.TempDir())
	t.Setenv("UM_STORE_MIGRATION_JSON_PATH", "")
	ctrl, err := control.NewController(&config.Config{
		GatewayTicketSecret: "test", Domain: "ms.net", Gateway: net.ParseIP("10.26.0.1"), Netmask: "255.255.255.0",
	}, s.DB())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ctrl.Stop)
	h := wwwUserHTTPHandler(s, ctrl.ProvisionWebAccount, netip.MustParseAddr("10.0.0.2"), wwwTestToken)
	call := func(method, route, body string, status int) *store.WebAccount {
		t.Helper()
		w := callWWWUserAPI(h, method, "/www/v1/"+route, body, "10.0.0.2", wwwTestToken)
		if w.Code != status {
			t.Fatalf("%s: status=%d want=%d body=%s", route, w.Code, status, w.Body)
		}
		if status != http.StatusOK {
			return nil
		}
		var a store.WebAccount
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		return &a
	}
	call("GET", "ready", "", 204)
	legacy := call("POST", "lookup", `{"provider":"microsoft","subject":"legacy-subject"}`, 200)
	if legacy.ID != "legacy" || legacy.SDLUserID != "sdl-legacy" || legacy.ProvisionStatus != store.WebAccountProvisioned {
		t.Fatalf("legacy account changed: %+v", legacy)
	}
	newAccount := `{"provider":"google","subject":"new-subject","email":"new@example.com","display_name":"New"}`
	a := call("POST", "register", newAccount, 200)
	if a.ProvisionStatus != "pending_control" || a.Group != "user.ms.net" {
		t.Fatalf("unexpected registration: %+v", a)
	}
	call("POST", "register", strings.ReplaceAll(newAccount, "new@example.com", "different@example.com"), 409)
	call("POST", "register", `{"provider":"google","subject":"another-subject","email":"NEW@example.com"}`, 409)
	var rollbackID string
	if err := s.DB().QueryRow(`SELECT id FROM users WHERE email = 'different@example.com'`).Scan(&rollbackID); err != sql.ErrNoRows {
		t.Fatalf("duplicate OAuth identity left an orphan row: %q, %v", rollbackID, err)
	}
	if _, err := s.DB().Exec(`ALTER TABLE um_users ADD CONSTRAINT fail_test_provision CHECK (false)`); err != nil {
		t.Fatal(err)
	}
	call("POST", "provision", `{"id":"`+a.ID+`"}`, 503)
	pending := call("POST", "lookup", `{"provider":"google","subject":"new-subject"}`, 200)
	if pending.ProvisionStatus != "pending_control" || pending.SDLUserID != a.SDLUserID {
		t.Fatalf("failed provisioning changed account: %+v", pending)
	}
	if _, err := s.DB().Exec(`ALTER TABLE um_users DROP CONSTRAINT fail_test_provision`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		p := call("POST", "provision", `{"id":"`+a.ID+`"}`, 200)
		if p.ProvisionStatus != store.WebAccountProvisioned || p.SDLUserID != a.SDLUserID {
			t.Fatalf("provisioning changed account: %+v", p)
		}
	}
	if err := s.DB().QueryRow(`SELECT user_id FROM um_users WHERE user_id = $1`, a.SDLUserID).Scan(&rollbackID); err != nil {
		t.Fatalf("retry did not persist the Control user: %v", err)
	}
	resolved := call("POST", "account", `{"id":"`+a.ID+`"}`, 200)
	if resolved.SDLUserID != a.SDLUserID || resolved.Email != a.Email {
		t.Fatalf("lookup by session ID changed account: %+v", resolved)
	}
	users, err := ctrl.UMListUsers(a.SDLUserID, "New")
	if err != nil || len(users) != 1 || users[0].Email != a.Email {
		t.Fatalf("Control admin profile: %+v, %v", users, err)
	}
	call("POST", "account", `{"id":"nonexistent"}`, 404)
}

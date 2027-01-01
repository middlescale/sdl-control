package handlers

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"sdl-control/control"

	log "github.com/sirupsen/logrus"
)

const (
	maxAdminHTTPRequestBytes  = 1 << 20
	adminHTTPReadTimeout      = 10 * time.Second
	adminHTTPIdleTimeout      = 30 * time.Second
	maxAdminHTTPOperationSecs = 30
	// WriteTimeout starts after the headers, so allow time for the body,
	// a bounded debug operation, and writing the response.
	adminHTTPWriteTimeout = adminHTTPReadTimeout + maxAdminHTTPOperationSecs*time.Second + 5*time.Second
)

func resolveAdminHTTPAddr(addr string, allowNonLoopback bool) (*net.TCPAddr, error) {
	listenAddr, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve admin HTTP address %s: %w", addr, err)
	}
	if !allowNonLoopback && !listenAddr.IP.IsLoopback() {
		return nil, fmt.Errorf("admin HTTP address %s is not loopback; use a loopback TLS proxy backend or explicitly set ADMIN_HTTP_ALLOW_NON_LOOPBACK=true for a trusted private network", addr)
	}
	return listenAddr, nil
}

func StartAdminHTTPServer(ctx context.Context, ctrl *control.Controller, addr string, token string, version string, allowNonLoopback bool) error {
	if strings.TrimSpace(token) == "" {
		return errors.New("admin HTTP bearer token is required")
	}
	listenAddr, err := resolveAdminHTTPAddr(addr, allowNonLoopback)
	if err != nil {
		return err
	}
	ln, err := net.ListenTCP("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("admin http listen %s: %w", addr, err)
	}
	mux := http.NewServeMux()
	if ctrl != nil {
		mux.HandleFunc("/readyz", readyzHandler(ctrl))
	}
	mux.Handle("/admin/v1/", adminHTTPAuth(token, adminHTTPHandler(ctrl, version)))
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       adminHTTPReadTimeout,
		WriteTimeout:      adminHTTPWriteTimeout,
		IdleTimeout:       adminHTTPIdleTimeout,
	}
	if !listenAddr.IP.IsLoopback() {
		log.Warnf("admin HTTP is listening on %s without TLS; use only behind a TLS proxy or on an isolated private network", ln.Addr())
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil && err != http.ErrServerClosed {
			log.Warnf("admin HTTP server shutdown failed: %v", err)
		}
	}()
	go func() {
		log.Infof("admin HTTP server listening on %s", ln.Addr())
		if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Errorf("admin HTTP server error: %v", err)
		}
	}()
	return nil
}

func adminHTTPAuth(token string, next http.Handler) http.Handler {
	expected := sha256.Sum256([]byte("Bearer " + strings.TrimSpace(token)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided := sha256.Sum256([]byte(strings.TrimSpace(r.Header.Get("Authorization"))))
		if subtle.ConstantTimeCompare(provided[:], expected[:]) != 1 {
			writeAdminHTTPJSON(w, http.StatusUnauthorized, adminResponse{OK: false, Error: "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

var adminReadActions = map[string]bool{
	"gateway_list":   true,
	"list_gateway":   true,
	"exit_node_list": true,
	"list_device":    true,
	"list_devices":   true,
	"list_users":     true,
	"dns_domains":            true,
	"dns_snapshot":           true,
	"version":                true,
	"manifest_shadow_status": true,
	"control_traffic":        true,
}

func adminHTTPHandler(ctrl *control.Controller, version string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeAdminHTTPJSON(w, http.StatusMethodNotAllowed, adminResponse{OK: false, Error: "method not allowed"})
			return
		}
		action := strings.TrimPrefix(r.URL.Path, "/admin/v1/")
		action = strings.Trim(action, "/")
		if r.Method != http.MethodPost && !adminReadActions[action] {
			writeAdminHTTPJSON(w, http.StatusMethodNotAllowed, adminResponse{OK: false, Error: "this action requires POST"})
			return
		}
		req, err := adminRequestFromHTTP(w, r)
		if err != nil {
			var sizeErr *http.MaxBytesError
			if errors.As(err, &sizeErr) {
				writeAdminHTTPJSON(w, http.StatusRequestEntityTooLarge, adminResponse{OK: false, Error: "request body too large"})
				return
			}
			writeAdminHTTPJSON(w, http.StatusBadRequest, adminResponse{OK: false, Error: err.Error()})
			return
		}
		if req.TimeoutSec > maxAdminHTTPOperationSecs {
			writeAdminHTTPJSON(w, http.StatusBadRequest, adminResponse{OK: false, Error: fmt.Sprintf("timeout_sec cannot exceed %d for admin HTTP", maxAdminHTTPOperationSecs)})
			return
		}
		writeAdminHTTPJSON(w, http.StatusOK, executeAdminRequest(ctrl, version, req))
	})
}

func adminRequestFromHTTP(w http.ResponseWriter, r *http.Request) (adminRequest, error) {
	action := strings.TrimPrefix(r.URL.Path, "/admin/v1/")
	action = strings.Trim(action, "/")
	req := adminRequest{Action: action}
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		req.UserID = q.Get("user_id")
		req.IDFilter = q.Get("id")
		req.NameFilter = q.Get("name")
		req.Group = q.Get("group")
		req.DeviceID = q.Get("device_id")
		req.Domain = q.Get("domain")
		req.Name = q.Get("name")
		return req, nil
	}
	if r.ContentLength > maxAdminHTTPRequestBytes {
		return adminRequest{}, &http.MaxBytesError{Limit: maxAdminHTTPRequestBytes}
	}
	body := http.MaxBytesReader(w, r.Body, maxAdminHTTPRequestBytes)
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil {
		return adminRequest{}, err
	}
	if len(data) == 0 {
		return req, nil
	}
	if err := json.Unmarshal(data, &req); err != nil {
		return adminRequest{}, err
	}
	if strings.TrimSpace(req.Action) == "" {
		req.Action = action
	}
	return req, nil
}

func writeAdminHTTPJSON(w http.ResponseWriter, status int, resp adminResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"sdl-control/control/store"

	log "github.com/sirupsen/logrus"
)

type wwwAccountStore interface {
	CheckWebAccounts(context.Context) error
	FindWebAccount(context.Context, string, string) (*store.WebAccount, error)
	GetWebAccount(context.Context, string) (*store.WebAccount, error)
	CreateWebAccount(context.Context, string, string, string, string) (*store.WebAccount, error)
}

func StartWWWUserHTTPServer(ctx context.Context, accounts wwwAccountStore, provision func(context.Context, string) (*store.WebAccount, error), addr, sourceIP, token string) error {
	allowedIP, err := netip.ParseAddr(sourceIP)
	if err != nil || !allowedIP.Is4() || (!allowedIP.IsPrivate() && !allowedIP.IsLoopback()) {
		return errors.New("WWW_USER_API_ALLOWED_IP must be a single private IPv4 address (or loopback for local testing)")
	}
	if len(strings.TrimSpace(token)) < 32 {
		return errors.New("WWW_USER_API_TOKEN must be at least 32 characters")
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return fmt.Errorf("listen for WWW User API: %w", err)
	}
	server := &http.Server{
		Handler:           wwwUserHTTPHandler(accounts, provision, allowedIP, token),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	go func() {
		log.Infof("WWW User API listening on %s (allowed peer %s, private network only)", ln.Addr(), allowedIP)
		if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("WWW User API stopped: %v", err)
		}
	}()
	return nil
}

type wwwAccountRequest struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	Subject  string `json:"subject"`
	Email    string `json:"email"`
	Name     string `json:"display_name"`
}

func wwwUserHTTPHandler(accounts wwwAccountStore, provision func(context.Context, string) (*store.WebAccount, error), allowedIP netip.Addr, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /www/v1/ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := accounts.CheckWebAccounts(ctx); err != nil {
			log.Warnf("WWW User API database readiness: %v", err)
			http.Error(w, "user store unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	serve := func(pattern string, operation func(context.Context, wwwAccountRequest) (*store.WebAccount, error)) {
		mux.HandleFunc("POST /www/v1/"+pattern, func(w http.ResponseWriter, r *http.Request) {
			var req wwwAccountRequest
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
			dec.DisallowUnknownFields()
			err := dec.Decode(&req)
			if err == nil {
				if err = dec.Decode(new(any)); err == io.EOF {
					err = nil
				} else if err == nil {
					err = errors.New("trailing JSON")
				}
			}
			var sizeErr *http.MaxBytesError
			if errors.As(err, &sizeErr) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			if err != nil || !req.valid(pattern) {
				http.Error(w, "invalid account request", http.StatusBadRequest)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			a, err := operation(ctx, req)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				http.Error(w, "account not found", http.StatusNotFound)
			case errors.Is(err, store.ErrWebAccountExists):
				http.Error(w, "account already exists", http.StatusConflict)
			case err != nil:
				// Don't return database errors (which can contain account data) to callers.
				log.Warnf("WWW User API %s failed (%T)", pattern, err)
				http.Error(w, "account operation failed", http.StatusServiceUnavailable)
			default:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(a)
			}
		})
	}
	serve("lookup", func(ctx context.Context, req wwwAccountRequest) (*store.WebAccount, error) {
		return accounts.FindWebAccount(ctx, req.Provider, req.Subject)
	})
	serve("account", func(ctx context.Context, req wwwAccountRequest) (*store.WebAccount, error) {
		return accounts.GetWebAccount(ctx, req.ID)
	})
	serve("register", func(ctx context.Context, req wwwAccountRequest) (*store.WebAccount, error) {
		return accounts.CreateWebAccount(ctx, req.Provider, req.Subject, strings.TrimSpace(req.Email), req.Name)
	})
	serve("provision", func(ctx context.Context, req wwwAccountRequest) (*store.WebAccount, error) {
		return provision(ctx, req.ID)
	})
	authenticated := adminHTTPAuth(token, mux)
	started := time.Now()
	var nextPeerWarning atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// Only trust the TCP peer. Forwarded/X-Forwarded-For must never grant access.
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || peer.Addr().Unmap() != allowedIP {
			now := time.Since(started).Nanoseconds()
			if next := nextPeerWarning.Load(); now >= next && nextPeerWarning.CompareAndSwap(next, now+int64(time.Minute)) {
				log.Warnf("WWW User API rejected peer=%q (allowed=%s)", r.RemoteAddr, allowedIP)
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		authenticated.ServeHTTP(w, r)
	})
}

func (r wwwAccountRequest) valid(operation string) bool {
	if operation == "account" || operation == "provision" {
		return r.ID != "" && len(r.ID) <= 128
	}
	if strings.TrimSpace(r.Subject) == "" || len(r.Subject) > 512 || (r.Provider != "google" && r.Provider != "microsoft") {
		return false
	}
	if operation == "lookup" {
		return true
	}
	// Only the trusted WWW service may assert a verified Google identity for registration.
	email := strings.TrimSpace(r.Email)
	addr, err := mail.ParseAddress(email)
	return operation == "register" && r.Provider == "google" && len(email) <= 254 &&
		err == nil && addr.Address == email && len(r.Name) <= 512
}

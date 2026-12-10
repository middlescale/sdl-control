package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

var ErrWebAccountExists = errors.New("web account already exists")

const WebAccountProvisioned = "provisioned"

type WebAccount struct {
	ID              string `json:"id"`
	Email           string `json:"email"`
	DisplayName     string `json:"display_name"`
	SDLUserID       string `json:"sdl_user_id"`
	Group           string `json:"group"`
	Domain          string `json:"domain"`
	ProvisionStatus string `json:"provision_status"`
}

const webAccountSelect = `SELECT u.id, u.email, u.display_name, a.sdl_user_id,
    a.group_name, a.domain_name, a.provision_status
    FROM users u JOIN sdl_accounts a ON a.user_id = u.id`

func scanWebAccount(row *sql.Row) (*WebAccount, error) {
	var a WebAccount
	if err := row.Scan(&a.ID, &a.Email, &a.DisplayName, &a.SDLUserID, &a.Group, &a.Domain, &a.ProvisionStatus); err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) FindWebAccount(ctx context.Context, provider, subject string) (*WebAccount, error) {
	return scanWebAccount(s.db.QueryRowContext(ctx, webAccountSelect+`
        JOIN oauth_identities o ON o.user_id = u.id WHERE o.provider = $1 AND o.provider_subject = $2`, provider, subject))
}

func (s *Store) GetWebAccount(ctx context.Context, id string) (*WebAccount, error) {
	return scanWebAccount(s.db.QueryRowContext(ctx, webAccountSelect+` WHERE u.id = $1`, id))
}

func (s *Store) CreateWebAccount(ctx context.Context, provider, subject, email, name string) (*WebAccount, error) {
	// The caller cannot choose a Control identity, group, or provisioning status.
	id := rand.Text()
	var randomID [8]byte
	_, _ = rand.Read(randomID[:]) // Go's crypto/rand.Read never returns an error.
	a := &WebAccount{ID: id, SDLUserID: fmt.Sprintf("sdl-%x", randomID), Email: email, DisplayName: name,
		Group: "user.ms.net", Domain: "ms.net", ProvisionStatus: "pending_control"}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, email, display_name) VALUES ($1, $2, $3)`, a.ID, a.Email, a.DisplayName); err != nil {
		return nil, webAccountInsertError(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO oauth_identities (provider, provider_subject, user_id) VALUES ($1, $2, $3)`, provider, subject, a.ID); err != nil {
		return nil, webAccountInsertError(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sdl_accounts (user_id, sdl_user_id, group_name, domain_name, provision_status)
        VALUES ($1, $2, $3, $4, $5)`, a.ID, a.SDLUserID, a.Group, a.Domain, a.ProvisionStatus); err != nil {
		return nil, webAccountInsertError(err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return a, nil
}

func webAccountInsertError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrWebAccountExists
	}
	return err
}

func (s *Store) MarkWebAccountProvisioned(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE sdl_accounts SET provision_status = $2, updated_at = now() WHERE user_id = $1`, id, WebAccountProvisioned)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) CheckWebAccounts(ctx context.Context) error {
	// Verify the actual tables/columns needed by account requests without reading user data.
	rows, err := s.db.QueryContext(ctx, webAccountSelect+` JOIN oauth_identities o ON o.user_id = u.id WHERE false`)
	if err != nil {
		return err
	}
	return rows.Close()
}

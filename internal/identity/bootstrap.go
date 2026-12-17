// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// MinBootstrapToken is the fewest characters a bootstrap token may have: 32 hex characters carry
// 128 bits.
const MinBootstrapToken = 32

var errBootstrap = fmt.Errorf("%w: the bootstrap token is wrong, or bootstrap is done", ErrUnauthenticated)

// Bootstrapped reports whether bootstrap is done, which only its row in identity_bootstrap
// records.
func (s *Service) Bootstrapped(ctx context.Context) (bool, error) {
	var done bool
	err := s.db.Read(ctx, func(tx store.Tx) (err error) {
		done, err = bootstrapped(tx)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("identity: bootstrap: %w", err)
	}
	return done, nil
}

func bootstrapped(tx store.Tx) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM identity_bootstrap`).Scan(&n)
	return n > 0, err
}

// Bootstrap creates the first Admin, the local person name with password and the admin role,
// for a client at source that gives token, the bootstrap token that New was given. It marks
// bootstrap done and records bootstrap_completed in the same transaction. A wrong token, and
// every token once bootstrap is done, gets ErrUnauthenticated, until ReopenBootstrap.
func (s *Service) Bootstrap(ctx context.Context, source netip.Addr, token string, name core.ConsumerID, password string) (User, error) {
	hash := sha256.Sum256([]byte(token))
	if s.bootstrap == nil || subtle.ConstantTimeCompare(hash[:], s.bootstrap[:]) != 1 {
		return User{}, errBootstrap
	}
	if done, err := s.Bootstrapped(ctx); err != nil || done {
		return User{}, cmp.Or(err, errBootstrap)
	}
	if err := validName(name); err != nil {
		return User{}, err
	}
	if err := validPassword(password); err != nil {
		return User{}, err
	}
	pw, err := s.hashPassword(ctx, password)
	if err != nil {
		return User{}, err
	}
	u := User{Name: name, Roles: []Role{RoleAdmin}, CreatedAt: s.now().UTC()}
	err = s.db.Write(ctx, func(tx store.Tx) error {
		if done, err := bootstrapped(tx); err != nil || done {
			return cmp.Or(err, errBootstrap)
		}
		if err := insertAccount(tx, kindUser, name, "", pw, u.CreatedAt); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO identity_role (account_id, role) VALUES (?, ?)`, string(name), string(RoleAdmin)); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO identity_bootstrap (id, done_at) VALUES (1, ?)`, u.CreatedAt.UnixNano()); err != nil {
			return err
		}
		by := Actor{ID: core.ActorID(name), Roles: u.Roles, Source: source}
		return s.record(tx, by, audit.BootstrapCompleted, u.CreatedAt, signInDetail{Account: string(name)})
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// ReopenBootstrap deletes the bootstrap row, so that the next decant serve needs a bootstrap token
// and a bootstrap creates a new local Admin, and records bootstrap_reopened with the time that
// bootstrap was done. It also sets the local sign-in switch to all, recording
// local_sign_in_changed, so that the new Admin can sign in. It is for an operator with access to
// the host, so its events have no actor. It reports whether bootstrap was done. When it was not,
// it changes and records nothing.
func (s *Service) ReopenBootstrap(ctx context.Context) (bool, error) {
	var reopened bool
	err := s.db.Write(ctx, func(tx store.Tx) error {
		var doneAt int64
		err := tx.QueryRow(`DELETE FROM identity_bootstrap RETURNING done_at`).Scan(&doneAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		reopened = true
		now := s.now().UTC()
		if err := s.record(tx, Actor{}, audit.BootstrapReopened, now, struct {
			DoneAt time.Time `json:"done_at"`
		}{time.Unix(0, doneAt).UTC()}); err != nil {
			return err
		}
		return s.setLocalSignIn(tx, Actor{}, LocalSignInAll, now)
	})
	if err != nil {
		return false, fmt.Errorf("identity: reopen bootstrap: %w", err)
	}
	return reopened, nil
}

// LocalSignIn is the local sign-in switch: which local people may sign in with a password.
type LocalSignIn string

const (
	// LocalSignInAll lets every enabled local person sign in. It is the default.
	LocalSignInAll LocalSignIn = "all"
	// LocalSignInBreakGlassOnly lets only break-glass Admins sign in with a password.
	LocalSignInBreakGlassOnly LocalSignIn = "break_glass_only"
)

// LocalSignIn returns the local sign-in switch.
func (s *Service) LocalSignIn(ctx context.Context) (LocalSignIn, error) {
	var mode LocalSignIn
	err := s.db.Read(ctx, func(tx store.Tx) (err error) {
		mode, err = localSignIn(tx)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("identity: local sign-in: %w", err)
	}
	return mode, nil
}

func localSignIn(tx store.Tx) (LocalSignIn, error) {
	var mode LocalSignIn
	err := tx.QueryRow(`SELECT mode FROM identity_local_sign_in`).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return LocalSignInAll, nil
	}
	return mode, err
}

// SetLocalSignIn sets the local sign-in switch to mode, and records local_sign_in_changed in the
// same transaction when it changes. break_glass_only needs an enabled break-glass Admin with a
// password, or no one could sign in with a password.
func (s *Service) SetLocalSignIn(ctx context.Context, by Actor, mode LocalSignIn) (LocalSignIn, error) {
	if mode != LocalSignInAll && mode != LocalSignInBreakGlassOnly {
		return "", fmt.Errorf("%w: mode %q is not all or break_glass_only", ErrInvalid, mode)
	}
	err := s.db.Write(ctx, func(tx store.Tx) error {
		if mode == LocalSignInBreakGlassOnly {
			if _, breakGlass, err := lastWayIn(tx); err != nil || breakGlass == 0 {
				return cmp.Or(err, fmt.Errorf("%w: no enabled local Admin with a password is break-glass, so break_glass_only would let no one sign in with a password; mark one first", ErrInvalid))
			}
		}
		return s.setLocalSignIn(tx, by, mode, s.now().UTC())
	})
	if err != nil {
		return "", err
	}
	return mode, nil
}

// setLocalSignIn sets the switch to mode in tx and records local_sign_in_changed, or does
// nothing when it is mode already.
func (s *Service) setLocalSignIn(tx store.Tx, by Actor, mode LocalSignIn, at time.Time) error {
	cur, err := localSignIn(tx)
	if err != nil || cur == mode {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO identity_local_sign_in (id, mode, changed_at) VALUES (1, ?, ?)
		ON CONFLICT (id) DO UPDATE SET mode = excluded.mode, changed_at = excluded.changed_at`, string(mode), at.UnixNano()); err != nil {
		return err
	}
	return s.record(tx, by, audit.LocalSignInChanged, at, struct {
		Mode LocalSignIn `json:"mode"`
	}{mode})
}

// lastWayIn counts the enabled local Admins who have a password, and how many of them are
// break-glass. A local person has no provider link. Provider Admins do not count, because a
// provider can end them silently, and nor does an Admin with no password, who cannot sign in.
func lastWayIn(tx store.Tx) (admins, breakGlass int, err error) {
	err = tx.QueryRow(`SELECT count(*), coalesce(sum(a.break_glass), 0) FROM identity_account a
		JOIN identity_role r ON r.account_id = a.id AND r.role = ?
		WHERE a.kind = ? AND a.disabled_at IS NULL AND a.password_hash <> ''
			AND NOT EXISTS (SELECT 1 FROM identity_provider_link l WHERE l.account_id = a.id)`,
		string(RoleAdmin), kindUser).Scan(&admins, &breakGlass)
	return admins, breakGlass, err
}

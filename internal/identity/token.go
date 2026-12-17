// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Purpose is what a token is for. It is fixed when the token is created.
type Purpose string

const (
	// PurposePull identifies the token's owner to the package gateway. It gets 401 on the
	// management API. Every service token has it.
	PurposePull Purpose = "pull"
	// PurposeAPI acts on the management API with its owner's current roles. It gets the
	// challenge on the package gateway.
	PurposeAPI Purpose = "api"
)

// How long a personal token lasts, from decision 6 of the fifth slice.
const (
	defaultTokenLife = 90 * 24 * time.Hour
	maxTokenLife     = 365 * 24 * time.Hour
)

// CreatePersonalToken issues a token of purpose for the person by.ID, and returns it with its
// secret, which is not stored and cannot be read again. A pull token needs the repositories that
// it may use, and an api token takes none. The token expires at expires, or defaultTokenLife from
// now when expires is zero, and expires may be at most maxTokenLife from now. A caller that is
// not a person gets ErrForbidden. The creation is recorded in the same
// transaction, with the person as the token's account.
func (s *Service) CreatePersonalToken(ctx context.Context, by Actor, purpose Purpose, repos []core.RepoID, expires time.Time) (Token, string, error) {
	now := s.now().UTC()
	switch {
	case purpose == PurposePull:
		var err error
		if repos, err = s.pullRepos(repos); err != nil {
			return Token{}, "", err
		}
	case purpose == PurposeAPI && len(repos) > 0:
		return Token{}, "", fmt.Errorf("%w: an api token takes no repositories", ErrInvalid)
	case purpose == PurposeAPI:
		repos = []core.RepoID{}
	default:
		return Token{}, "", fmt.Errorf("%w: purpose %q is not pull or api", ErrInvalid, purpose)
	}
	if expires.IsZero() {
		expires = now.Add(defaultTokenLife)
	}
	switch expires = expires.UTC(); {
	case !expires.After(now):
		return Token{}, "", fmt.Errorf("%w: expires_at must be in the future", ErrInvalid)
	case expires.After(now.Add(maxTokenLife)):
		return Token{}, "", fmt.Errorf("%w: a personal token lasts at most %d days, so expires_at may be no later than %s",
			ErrInvalid, maxTokenLife/(24*time.Hour), now.Add(maxTokenLife).Format(time.RFC3339))
	}
	reposJSON, err := json.Marshal(repos)
	if err != nil {
		return Token{}, "", err
	}
	secret := newSecret()
	hash := sha256.Sum256([]byte(secret))
	t := Token{ID: core.CredentialID(uuid.NewV7().String()), Account: core.ConsumerID(by.ID), Purpose: purpose, Repos: repos,
		CreatedAt: now, ExpiresAt: expires}
	err = s.db.Write(ctx, func(tx store.Tx) error {
		res, err := tx.Exec(`INSERT INTO identity_token (id, account_id, hash, repos, purpose, created_at, expires_at)
			SELECT ?, id, ?, ?, ?, ?, ? FROM identity_account WHERE id = ? AND kind = ?`,
			string(t.ID), hash[:], string(reposJSON), string(purpose), now.UnixNano(), expires.UnixNano(), string(by.ID), kindUser)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: only a person has personal tokens, and %q is not one", ErrForbidden, by.ID)
		}
		return s.record(tx, by, audit.TokenChanged, now, tokenChange{Action: "created", Token: t.ID, Account: t.Account,
			Repositories: repos, Purpose: purpose, ExpiresAt: expires})
	})
	if err != nil {
		return Token{}, "", err
	}
	return t, secret, nil
}

// PersonalTokens returns the tokens of the person by.ID, oldest first, revoked and expired ones
// included. A caller that is not a person has none.
func (s *Service) PersonalTokens(ctx context.Context, by Actor) ([]Token, error) {
	ts := []Token{}
	err := s.db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT t.id, t.purpose, t.repos, t.created_at, t.expires_at, t.revoked_at
			FROM identity_token t JOIN identity_account a ON a.id = t.account_id
			WHERE a.id = ? AND a.kind = ? ORDER BY t.created_at, t.id`, string(by.ID), kindUser)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t := Token{Account: core.ConsumerID(by.ID)}
			var repos string
			var created int64
			var expires, revoked sql.NullInt64
			if err := rows.Scan(&t.ID, &t.Purpose, &repos, &created, &expires, &revoked); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(repos), &t.Repos); err != nil {
				return fmt.Errorf("token %s: %w", t.ID, err)
			}
			t.CreatedAt = time.Unix(0, created).UTC()
			if expires.Valid {
				t.ExpiresAt = time.Unix(0, expires.Int64).UTC()
			}
			if revoked.Valid {
				t.RevokedAt = time.Unix(0, revoked.Int64).UTC()
			}
			ts = append(ts, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("identity: personal tokens: %w", err)
	}
	return ts, nil
}

// APIToken returns the person whose api token cred holds, with the roles they hold now, as the
// caller of a management request. A credential that is not a bearer token, or a token that is
// unknown, revoked, expired, a pull token, a disabled person's, or one of a person whose provider
// sign-in is stale, gives ErrUnauthenticated.
func (s *Service) APIToken(ctx context.Context, cred core.PresentedCredential) (Actor, error) {
	if cred.Scheme != "bearer" || cred.Secret == "" {
		return Actor{}, ErrUnauthenticated
	}
	hash := sha256.Sum256([]byte(cred.Secret))
	now := s.now()
	var account string
	var issuer sql.NullString
	var signedIn int64
	var roles []Role
	err := s.db.Read(ctx, func(tx store.Tx) error {
		err := tx.QueryRow(`SELECT t.account_id, l.issuer, coalesce(l.signed_in_at, 0) FROM identity_token t
			JOIN identity_account a ON a.id = t.account_id LEFT JOIN identity_provider_link l ON l.account_id = a.id
			WHERE t.hash = ? AND t.revoked_at IS NULL AND t.purpose = ? AND t.expires_at > ? AND a.kind = ? AND a.disabled_at IS NULL`,
			hash[:], string(PurposeAPI), now.UnixNano(), kindUser).Scan(&account, &issuer, &signedIn)
		if err != nil {
			return err
		}
		roles, err = heldRoles(tx, account)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !s.fresh(issuer, signedIn, now)) {
		return Actor{}, ErrUnauthenticated
	}
	if err != nil {
		return Actor{}, fmt.Errorf("identity: api token: %w", err)
	}
	return Actor{ID: core.ActorID(account), Roles: roles}, nil
}

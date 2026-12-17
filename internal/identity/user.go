// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Role is what a person may do through the management API.
type Role string

const (
	RoleViewer          Role = "viewer"
	RoleDeveloper       Role = "developer"
	RoleSecurityAnalyst Role = "security_analyst"
	RolePolicyAdmin     Role = "policy_admin"
	RoleAdmin           Role = "admin"
)

// Valid reports whether r is one of the five roles.
func (r Role) Valid() bool {
	switch r {
	case RoleViewer, RoleDeveloper, RoleSecurityAnalyst, RolePolicyAdmin, RoleAdmin:
		return true
	}
	return false
}

// User is a person.
type User struct {
	Name        core.ConsumerID `json:"name"`
	DisplayName string          `json:"display_name"`
	// Roles are the roles an administrator granted, sorted.
	Roles []Role `json:"roles"`
	// BreakGlass marks a local Admin who may sign in while local sign-in is break_glass_only.
	BreakGlass bool `json:"break_glass"`
	// DisabledAt is zero while the person is enabled.
	DisabledAt time.Time `json:"disabled_at,omitzero"`
	CreatedAt  time.Time `json:"created_at"`
}

// UserChange is a change to a person. A nil field leaves that part as it is.
type UserChange struct {
	// Roles replaces the roles an administrator granted.
	DisplayName *string
	Roles       *[]Role
	Disabled    *bool
	BreakGlass  *bool
}

// rolesChange is the Detail of a UserRolesChanged event.
type rolesChange struct {
	Account core.ConsumerID `json:"account"`
	Added   []Role          `json:"added"`
	Removed []Role          `json:"removed"`
}

// disabledChange is the Detail of a UserDisabled event. Disabled is false when the person is
// enabled again.
type disabledChange struct {
	Account  core.ConsumerID `json:"account"`
	Disabled bool            `json:"disabled"`
}

// breakGlassChange is the Detail of a BreakGlassChanged event.
type breakGlassChange struct {
	Account    core.ConsumerID `json:"account"`
	BreakGlass bool            `json:"break_glass"`
}

// CreateUser creates a local person with no password and no roles, and records the creation in
// the same transaction.
func (s *Service) CreateUser(ctx context.Context, by Actor, account core.ConsumerID, displayName string) (User, error) {
	at, err := s.createAccount(ctx, by, kindUser, account, displayName, audit.UserCreated)
	if err != nil {
		return User{}, err
	}
	return User{Name: account, DisplayName: displayName, Roles: []Role{}, CreatedAt: at}, nil
}

// ProvisionUser creates a local person with a password and their initial roles in one
// transaction, so a failed grant or password cannot leave a partial account.
func (s *Service) ProvisionUser(ctx context.Context, by Actor, account core.ConsumerID, displayName, password string, roles []Role) (User, error) {
	if err := validName(account); err != nil {
		return User{}, err
	}
	if err := validPassword(password); err != nil {
		return User{}, err
	}
	hash, err := s.hashPassword(ctx, password)
	if err != nil {
		return User{}, err
	}
	u := User{Name: account, DisplayName: displayName, Roles: []Role{}, CreatedAt: s.now().UTC()}
	err = s.db.Write(ctx, func(tx store.Tx) error {
		if err := insertAccount(tx, kindUser, account, displayName, hash, u.CreatedAt); err != nil {
			return err
		}
		detail := signInDetail{Account: string(account)}
		if err := s.record(tx, by, audit.UserCreated, u.CreatedAt, detail); err != nil {
			return err
		}
		if err := s.record(tx, by, audit.PasswordChanged, u.CreatedAt, detail); err != nil {
			return err
		}
		return s.setRoles(tx, by, &u, roles, u.CreatedAt)
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// Users returns every person, sorted by name.
func (s *Service) Users(ctx context.Context) ([]User, error) {
	return s.listUsers(ctx, false)
}

// LocalUsers excludes provider-linked people and service accounts.
func (s *Service) LocalUsers(ctx context.Context) ([]User, error) {
	return s.listUsers(ctx, true)
}

func (s *Service) listUsers(ctx context.Context, local bool) ([]User, error) {
	var us []User
	err := s.db.Read(ctx, func(tx store.Tx) (err error) {
		us, err = users(tx, "", local)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("identity: users: %w", err)
	}
	return us, nil
}

// UpdateUser applies c to the person account and returns the person as changed. Each part that
// changes writes one event in the same transaction: UserRenamed, UserRolesChanged, UserDisabled, or
// BreakGlassChanged. Disabling a person also deletes their sessions in that transaction. A part
// that changes nothing writes nothing. Only a local Admin may be break-glass. A change that would
// leave no enabled local Admin with a password, or no enabled break-glass Admin with a password
// where one was, gets ErrInvalid and changes nothing, because
// the admin token is gone, a provider can end a provider Admin silently, and an Admin with no
// password cannot sign in.
func (s *Service) UpdateUser(ctx context.Context, by Actor, account core.ConsumerID, c UserChange) (User, error) {
	var u User
	err := s.db.Write(ctx, func(tx store.Tx) error {
		found, err := users(tx, account, c.DisplayName != nil)
		if err != nil {
			return err
		}
		if account == "" || len(found) == 0 {
			return fmt.Errorf("person %q %w", account, ErrNotFound)
		}
		u = found[0]
		admins, breakGlass, err := lastWayIn(tx)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if c.DisplayName != nil && *c.DisplayName != u.DisplayName {
			u.DisplayName = *c.DisplayName
			if _, err := tx.Exec(`UPDATE identity_account SET display_name = ? WHERE id = ?`, u.DisplayName, string(account)); err != nil {
				return err
			}
			if err := s.record(tx, by, audit.UserRenamed, now, signInDetail{Account: string(account)}); err != nil {
				return err
			}
		}
		if c.Roles != nil {
			if err := s.setRoles(tx, by, &u, *c.Roles, now); err != nil {
				return err
			}
		}
		if c.Disabled != nil && *c.Disabled != !u.DisabledAt.IsZero() {
			disabledAt := sql.NullInt64{Int64: now.UnixNano(), Valid: *c.Disabled}
			if _, err := tx.Exec(`UPDATE identity_account SET disabled_at = ? WHERE id = ?`, disabledAt, string(account)); err != nil {
				return err
			}
			// Disabling ends the person's sessions, so enabling them again does not bring back
			// one that may have been stolen.
			if *c.Disabled {
				if _, err := tx.Exec(`DELETE FROM identity_session WHERE account_id = ?`, string(account)); err != nil {
					return err
				}
			}
			if err := s.record(tx, by, audit.UserDisabled, now, disabledChange{Account: account, Disabled: *c.Disabled}); err != nil {
				return err
			}
			u.DisabledAt = time.Time{}
			if *c.Disabled {
				u.DisabledAt = now
			}
		}
		if c.BreakGlass != nil && *c.BreakGlass != u.BreakGlass {
			if _, err := tx.Exec(`UPDATE identity_account SET break_glass = ? WHERE id = ?`, *c.BreakGlass, string(account)); err != nil {
				return err
			}
			if err := s.record(tx, by, audit.BreakGlassChanged, now, breakGlassChange{Account: account, BreakGlass: *c.BreakGlass}); err != nil {
				return err
			}
			u.BreakGlass = *c.BreakGlass
		}
		if u.BreakGlass && !slices.Contains(u.Roles, RoleAdmin) {
			return fmt.Errorf("%w: only a local Admin may be break-glass, and %q would not be an Admin; clear break_glass too", ErrInvalid, account)
		}
		if u.BreakGlass {
			var linked bool
			if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM identity_provider_link WHERE account_id = ?)`, string(account)).Scan(&linked); err != nil {
				return err
			}
			if linked {
				return fmt.Errorf("%w: only a local Admin may be break-glass, and %q signs in through a provider", ErrInvalid, account)
			}
		}
		return preserveAdmins(tx, account, admins, breakGlass)
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

func (s *Service) setRoles(tx store.Tx, by Actor, u *User, requested []Role, now time.Time) error {
	account := u.Name
	roles := slices.Clone(requested)
	for _, r := range roles {
		if !r.Valid() {
			return fmt.Errorf("%w: role %q is not one of viewer, developer, security_analyst, policy_admin and admin", ErrInvalid, r)
		}
	}
	slices.Sort(roles)
	roles = slices.Compact(roles)
	d := rolesChange{Account: account, Added: missing(roles, u.Roles), Removed: missing(u.Roles, roles)}
	for _, r := range d.Added {
		if _, err := tx.Exec(`INSERT INTO identity_role (account_id, role) VALUES (?, ?)`, string(account), string(r)); err != nil {
			return err
		}
	}
	for _, r := range d.Removed {
		if _, err := tx.Exec(`DELETE FROM identity_role WHERE account_id = ? AND role = ?`, string(account), string(r)); err != nil {
			return err
		}
	}
	if len(d.Added)+len(d.Removed) > 0 {
		if err := s.record(tx, by, audit.UserRolesChanged, now, d); err != nil {
			return err
		}
		u.Roles = roles
	}
	return nil
}

func preserveAdmins(tx store.Tx, account core.ConsumerID, admins, breakGlass int) error {
	adminsAfter, breakGlassAfter, err := lastWayIn(tx)
	switch {
	case err != nil:
		return err
	case admins > 0 && adminsAfter == 0:
		return fmt.Errorf("%w: %q is the last enabled local Admin, and one must remain so that someone can administer decant; make another local person an Admin first", ErrInvalid, account)
	case breakGlass > 0 && breakGlassAfter == 0:
		return fmt.Errorf("%w: %q is the last enabled break-glass Admin, and one must remain; mark another local Admin as break-glass first", ErrInvalid, account)
	}
	return nil
}

// DeleteUser removes a local person and every credential in the same transaction.
// Keep only the name reserved so that existing rules and exceptions cannot transfer.
func (s *Service) DeleteUser(ctx context.Context, by Actor, account core.ConsumerID) error {
	return s.db.Write(ctx, func(tx store.Tx) error {
		found, err := users(tx, account, true)
		if err != nil {
			return err
		}
		if account == "" || len(found) == 0 {
			return fmt.Errorf("local person %q %w", account, ErrNotFound)
		}
		admins, breakGlass, err := lastWayIn(tx)
		if err != nil {
			return err
		}
		for _, query := range []string{
			`DELETE FROM identity_session WHERE account_id = ?`,
			`DELETE FROM identity_token WHERE account_id = ?`,
			`DELETE FROM identity_role WHERE account_id = ?`,
			`DELETE FROM identity_account WHERE id = ?`,
			`INSERT INTO identity_retired_name (id) VALUES (?)`,
		} {
			if _, err := tx.Exec(query, string(account)); err != nil {
				return err
			}
		}
		if err := preserveAdmins(tx, account, admins, breakGlass); err != nil {
			return err
		}
		return s.record(tx, by, audit.UserDeleted, s.now(), signInDetail{Account: string(account)})
	})
}

// record writes one control-plane event in tx, with by as its actor and detail as its Detail.
func (s *Service) record(tx store.Tx, by Actor, kind audit.Kind, at time.Time, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	return s.rec.RecordTx(tx, audit.Event{Kind: kind, Actor: by.ID, Source: by.Source, At: at, Detail: b})
}

// users reads the person account, or every person when account is empty, sorted by name, with
// the roles an administrator granted each one. For a local list, exclude provider links.
func users(tx store.Tx, account core.ConsumerID, local bool) ([]User, error) {
	rows, err := tx.Query(`SELECT a.id, a.display_name, a.break_glass, a.disabled_at, a.created_at,
			json_group_array(r.role) FILTER (WHERE r.role IS NOT NULL)
		FROM identity_account a LEFT JOIN identity_role r ON r.account_id = a.id
		WHERE a.kind = ? AND (? = '' OR a.id = ?)
			AND (NOT ? OR NOT EXISTS (SELECT 1 FROM identity_provider_link WHERE account_id = a.id))
		GROUP BY a.id ORDER BY a.id`, kindUser, string(account), string(account), local)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	us := []User{}
	for rows.Next() {
		var u User
		var disabledAt sql.NullInt64
		var createdAt int64
		var roles string
		if err := rows.Scan(&u.Name, &u.DisplayName, &u.BreakGlass, &disabledAt, &createdAt, &roles); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(roles), &u.Roles); err != nil {
			return nil, fmt.Errorf("roles of %s: %w", u.Name, err)
		}
		slices.Sort(u.Roles)
		if disabledAt.Valid {
			u.DisabledAt = time.Unix(0, disabledAt.Int64).UTC()
		}
		u.CreatedAt = time.Unix(0, createdAt).UTC()
		us = append(us, u)
	}
	return us, rows.Err()
}

// missing returns the roles in a that b lacks. Both are sorted, and so is the result.
func missing(a, b []Role) []Role {
	out := []Role{}
	for _, r := range a {
		if !slices.Contains(b, r) {
			out = append(out, r)
		}
	}
	return out
}

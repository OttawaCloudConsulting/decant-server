// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Sign-in limits and session lifetimes, from decisions 5 and 8 of the fifth slice.
const (
	// failureWindow is how long failed sign-ins count, from the first failure in the window.
	failureWindow = 15 * time.Minute
	// sourceLimit is the failures a source address may have in a window. Its next sign-in is
	// refused before any hash, write or event.
	sourceLimit = 20
	// accountLimit is the failures a person may have in a window. The last one locks them.
	accountLimit = 5
	lockFor      = 15 * time.Minute
	sessionIdle  = time.Hour
	// MaxSessionAge is how long a session lasts however often it is used.
	MaxSessionAge = 12 * time.Hour
	// sessionTouch is how old a session's last-seen time gets before a request moves it.
	sessionTouch = time.Minute
	// minPassword is the fewest characters a password may have, as NIST SP 800-63B-4 asks of a
	// password that is the only factor.
	minPassword = 15
	// maxBreakGlassWait is the longest that a break-glass person's attempt waits before it is
	// checked, from decision 8 of the fifth slice.
	maxBreakGlassWait = time.Minute
	// maxBreakGlassWaiters is how many attempts one source may have in flight for one break-glass
	// person while their failures in a row make attempts wait. Waiting costs nothing and counts
	// nothing, and each delay checks one attempt, so every extra attempt that waits makes the
	// Admin's own attempt less likely to be the one checked. One is enough for an honest client: a
	// second attempt from the same source could never be checked sooner than the first. The bound
	// is per source and person, never per person alone, which would let one attacker's waiting
	// attempt shut the Admin out.
	maxBreakGlassWaiters = 1
)

// Why a sign-in failed, as the sign_in_failed event records it.
const (
	reasonUnknown     = "unknown_account"
	reasonLocked      = "locked"
	reasonNoPassword  = "no_password"
	reasonBadPassword = "bad_password"
	reasonDisabled    = "disabled"
	// reasonBreakGlassOnly is a right password of a local person who is not break-glass, while
	// local sign-in is break_glass_only.
	reasonBreakGlassOnly = "break_glass_only"
)

// errWaitAgain sends an attempt back to wait, because another attempt's failure moved the time
// that the next check of a break-glass person may run.
var errWaitAgain = errors.New("identity: wait again")

// LimitedError refuses a sign-in from a source address that has passed its limit of failed
// sign-ins. RetryAfter is the rest of the source's window. It also refuses an attempt for a
// break-glass person from a source that already has maxBreakGlassWaiters in flight for them, and
// RetryAfter is then the rest of the wait. A source at its concurrent sign-in limit can retry
// after one second, regardless of its failures.
type LimitedError struct {
	RetryAfter time.Duration
	busy       bool
}

func (e *LimitedError) Error() string {
	if e.busy {
		return "too many concurrent sign-ins from this address"
	}
	return "too many failed sign-ins from this address"
}

// window counts failures in a fixed window of failureWindow that opens at the first failure.
type window struct {
	failures int
	since    time.Time
}

func (w window) count(now time.Time) int {
	if now.Sub(w.since) >= failureWindow {
		return 0
	}
	return w.failures
}

func (w window) add(now time.Time) window {
	if w.count(now) == 0 {
		return window{failures: 1, since: now}
	}
	return window{failures: w.failures + 1, since: w.since}
}

// attempt is what a sign-in reads: its source's failures, the person it names, or nil when the
// name is not a person, and the local sign-in switch.
type attempt struct {
	source window
	person *signInPerson
	mode   LocalSignIn
}

type signInPerson struct {
	hash       string // empty: no password
	disabled   bool
	breakGlass bool
	// failures is the failures in the window that opened at failures.since. For a break-glass
	// person, failures.since is the last failure, so the count runs while failures keep coming.
	failures    window
	lockedUntil time.Time
}

// limited returns a *LimitedError with the rest of the window when w, a source's failures, has
// passed the source limit, and counts it in sign_in_limited.
func (w window) limited(now time.Time) error {
	if w.count(now) < sourceLimit {
		return nil
	}
	signInLimited.Add(1)
	return &LimitedError{RetryAfter: w.since.Add(failureWindow).Sub(now)}
}

// locked reports whether the person is locked. A break-glass person never is.
func (a attempt) locked(now time.Time) bool {
	return a.person != nil && !a.person.breakGlass && now.Before(a.person.lockedUntil)
}

// checkAt is the earliest time that the attempt may be checked. After a break-glass person's
// failures in a row, it is 1 second after the last one, doubling with each failure up to
// maxBreakGlassWait. The count ends when failureWindow passes with no failure. For anyone else it
// is the zero time.
func (a attempt) checkAt(now time.Time) time.Time {
	if a.person == nil || !a.person.breakGlass {
		return time.Time{}
	}
	n := a.person.failures.count(now)
	if n == 0 {
		return time.Time{}
	}
	return a.person.failures.since.Add(min(maxBreakGlassWait, time.Second<<min(n-1, 6)))
}

// verdict returns why the attempt fails, or "" when it succeeds. ok reports that the password
// matched checked, the hash that the attempt's hash step used. signIn applies the local sign-in
// switch, which only a sign-in is subject to.
func (a attempt) verdict(now time.Time, checked string, ok, signIn bool) string {
	switch {
	case a.person == nil:
		return reasonUnknown
	case a.locked(now):
		return reasonLocked
	case a.person.hash == "":
		return reasonNoPassword
	case !ok || a.person.hash != checked:
		return reasonBadPassword
	case a.person.disabled:
		return reasonDisabled
	case signIn && a.mode == LocalSignInBreakGlassOnly && !a.person.breakGlass:
		return reasonBreakGlassOnly
	}
	return ""
}

// sourceKey is the key of a source address's failures. Every unresolved source shares one. An
// IPv6 source is keyed by its /64, because a client is commonly given a whole /64 and can send
// from any address in it. Only the key is masked: events record the full address. A row that an
// earlier build keyed by a full IPv6 address is no longer read, and ends with its window.
func sourceKey(source netip.Addr) string {
	if !source.IsValid() {
		return ""
	}
	if source = source.Unmap(); source.Is4() {
		return source.String()
	}
	return netip.PrefixFrom(source.WithZone(""), 64).Masked().String()
}

// A waiter with a name counts attempts in backoff for that break-glass person.
// The source alone counts local sign-ins queued for or holding a hash slot.
type waiter struct{ source, name string }

func (s *Service) startWaiting(k waiter, limit int) bool {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	if s.waiting[k] >= limit {
		return false
	}
	s.waiting[k]++
	return true
}

// stopWaiting undoes one startWaiting that reported true.
func (s *Service) stopWaiting(k waiter) {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	if s.waiting[k]--; s.waiting[k] <= 0 {
		delete(s.waiting, k)
	}
}

// readSource returns the failures of source.
func readSource(tx store.Tx, source netip.Addr) (window, error) {
	var failures int
	var since int64
	err := tx.QueryRow(`SELECT failures, since FROM identity_sign_in_source WHERE source = ?`, sourceKey(source)).Scan(&failures, &since)
	if errors.Is(err, sql.ErrNoRows) {
		return window{}, nil
	}
	return window{failures: failures, since: time.Unix(0, since)}, err
}

// countSourceFailure adds a failure at now to source, whose failures were w, and deletes the source
// rows whose window has ended.
func countSourceFailure(tx store.Tx, source netip.Addr, w window, now time.Time) error {
	if _, err := tx.Exec(`DELETE FROM identity_sign_in_source WHERE since <= ?`, now.Add(-failureWindow).UnixNano()); err != nil {
		return err
	}
	w = w.add(now)
	_, err := tx.Exec(`INSERT INTO identity_sign_in_source (source, failures, since) VALUES (?, ?, ?)
		ON CONFLICT (source) DO UPDATE SET failures = excluded.failures, since = excluded.since`,
		sourceKey(source), w.failures, w.since.UnixNano())
	return err
}

func readAttempt(tx store.Tx, source netip.Addr, name string) (attempt, error) {
	var a attempt
	var err error
	if a.source, err = readSource(tx, source); err != nil {
		return attempt{}, err
	}
	if a.mode, err = localSignIn(tx); err != nil {
		return attempt{}, err
	}
	var p signInPerson
	var failures int
	var since int64
	var disabledAt sql.NullInt64
	var lockedUntil int64
	err = tx.QueryRow(`SELECT password_hash, disabled_at, break_glass, sign_in_failures, failures_since, locked_until
		FROM identity_account WHERE id = ? AND kind = ?`, name, kindUser).Scan(&p.hash, &disabledAt, &p.breakGlass, &failures, &since, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return a, nil
	}
	if err != nil {
		return attempt{}, err
	}
	p.disabled = disabledAt.Valid
	p.failures = window{failures: failures, since: time.Unix(0, since)}
	p.lockedUntil = time.Unix(0, lockedUntil)
	a.person = &p
	return a, nil
}

// signInDetail is the Detail of the sign-in events. Account is left out for a name that is
// not a person, because a typed name can be a pasted password. Provider is set for a sign-in
// through a provider, and Error holds what the provider or the ID token's check said when that
// sign-in fails.
type signInDetail struct {
	Account     string    `json:"account,omitempty"`
	Provider    string    `json:"provider,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Error       string    `json:"error,omitempty"`
	LockedUntil time.Time `json:"locked_until,omitzero"`
}

// SignIn checks name's password, typed at source, and when it is right starts a session for
// the person. It returns the person and the session's secret, which is stored only as its
// hash. A wrong attempt returns ErrUnauthenticated, and an attempt from a source that has passed
// its limit returns a *LimitedError. While local sign-in is break_glass_only, a right password of
// a person who is not break-glass returns ErrForbidden. Every attempt for a break-glass person
// that is checked raises the alert: a break_glass_used event, the break_glass_sign_ins counter,
// and a log line at WARN.
func (s *Service) SignIn(ctx context.Context, source netip.Addr, name, password string) (Actor, string, error) {
	var by Actor
	var secret string
	_, err := s.checkPassword(ctx, source, name, password, func(tx store.Tx, now time.Time) (err error) {
		if secret, err = newSession(tx, name, now); err != nil {
			return err
		}
		roles, err := heldRoles(tx, name)
		if err != nil {
			return err
		}
		by = Actor{ID: core.ActorID(name), Roles: roles, Source: source}
		return s.record(tx, by, audit.SignIn, now, signInDetail{Account: name})
	})
	if err != nil {
		return Actor{}, "", err
	}
	return by, secret, nil
}

// checkPassword checks a password typed for name at source, in the order that section 3.7 of
// the architecture gives: the source limit, a break-glass person's wait, a hash slot, the account
// lock, the hash, and one write that reads all of them again. The attempt holds its slot until
// that write ends, so at most one attempt per slot has hashed and not yet counted its failure.
// An attempt whose wait another attempt's failure moved meanwhile goes back to wait. While a
// break-glass person's failures make attempts wait, one source may have only maxBreakGlassWaiters
// attempts in flight for them, from the first read that shows the wait until the attempt ends, and
// another gets a *LimitedError for the rest of the wait, before any hash, write or event. When the
// password is right, then runs in that write, if it is not nil, and checkPassword returns the
// stored hash that matched. Otherwise it records the failure and returns ErrUnauthenticated, or
// returns a *LimitedError and records nothing. then is nil for a check that is not a sign-in,
// which the local sign-in switch and the break-glass alert do not apply to.
func (s *Service) checkPassword(ctx context.Context, source netip.Addr, name, password string, then func(store.Tx, time.Time) error) (string, error) {
	backoff := waiter{sourceKey(source), name}
	var inFlight bool
	defer func() {
		if inFlight {
			s.stopWaiting(backoff)
		}
	}()
	for {
		a, err := s.readAttempt(ctx, source, name)
		if err != nil {
			return "", err
		}
		now := s.now()
		if err := a.source.limited(now); err != nil {
			return "", err
		}
		at := a.checkAt(now)
		if !at.IsZero() && !inFlight {
			if inFlight = s.startWaiting(backoff, maxBreakGlassWaiters); !inFlight {
				signInLimited.Add(1)
				return "", &LimitedError{RetryAfter: max(0, at.Sub(now))}
			}
		}
		if now.Before(at) {
			if err := s.sleep(ctx, at.Sub(now)); err != nil {
				return "", err
			}
			continue
		}
		checked, err := s.checkInSlot(ctx, source, name, password, then)
		if errors.Is(err, errWaitAgain) {
			continue
		}
		return checked, err
	}
}

func (s *Service) readAttempt(ctx context.Context, source netip.Addr, name string) (a attempt, err error) {
	err = s.db.Read(ctx, func(tx store.Tx) error {
		a, err = readAttempt(tx, source, name)
		return err
	})
	if err != nil {
		return attempt{}, fmt.Errorf("identity: sign-in: %w", err)
	}
	return a, nil
}

// checkInSlot runs the steps of checkPassword from the hash slot on, and returns errWaitAgain
// when the attempt must wait first.
func (s *Service) checkInSlot(ctx context.Context, source netip.Addr, name, password string, then func(store.Tx, time.Time) error) (string, error) {
	signIn := then != nil
	if signIn {
		// Count successful attempts too. Leave at least half the slots for other sources.
		// With one slot, the active source cannot also queue behind itself.
		k := waiter{source: sourceKey(source)}
		if !s.startWaiting(k, max(1, cap(s.slots)/2)) {
			signInLimited.Add(1)
			return "", &LimitedError{RetryAfter: time.Second, busy: true}
		}
		defer s.stopWaiting(k)
	}
	var checked string
	err := s.inSlot(ctx, func() error {
		a, err := s.readAttempt(ctx, source, name)
		if err != nil {
			return err
		}
		now := s.now()
		if err := a.source.limited(now); err != nil {
			return err
		}
		if now.Before(a.checkAt(now)) {
			return errWaitAgain
		}
		var ok bool
		if !a.locked(now) {
			checked = s.dummy
			if a.person != nil && a.person.hash != "" {
				checked = a.person.hash
			}
			ok = s.hasher.check(checked, password)
		}
		var reason string
		var alert bool
		err = s.db.Write(ctx, func(tx store.Tx) error {
			now := s.now()
			a, err := readAttempt(tx, source, name)
			if err != nil {
				return err
			}
			if err := a.source.limited(now); err != nil {
				return err
			}
			if now.Before(a.checkAt(now)) {
				return errWaitAgain
			}
			reason = a.verdict(now, checked, ok, signIn)
			switch {
			case reason != "":
				err = s.recordFailure(tx, source, name, a, reason, now)
			case then != nil:
				err = then(tx, now)
			}
			if alert = signIn && a.person != nil && a.person.breakGlass; err != nil || !alert {
				return err
			}
			by := Actor{Source: source}
			if reason == "" {
				by.ID = core.ActorID(name)
			}
			return s.record(tx, by, audit.BreakGlassUsed, now, signInDetail{Account: name, Reason: reason})
		})
		if err != nil {
			return err
		}
		if alert {
			breakGlassSignIns.Add(1)
			slog.Warn("identity: break-glass account used", "account", name, "source", source, "signed_in", reason == "", "reason", reason)
		}
		switch reason {
		case "":
			return nil
		case reasonBreakGlassOnly:
			return fmt.Errorf("%w: local sign-in is limited to break-glass accounts; sign in through a provider", ErrForbidden)
		}
		return fmt.Errorf("%w: the name or password is wrong", ErrUnauthenticated)
	})
	if err != nil {
		return "", err
	}
	return checked, nil
}

// recordFailure counts a failed sign-in for its source and, unless the person is locked or only
// the local sign-in switch refused them, for the person, and records sign_in_failed, and
// account_locked when this failure locks the person. A break-glass person is never locked: the
// failure moves the time that their next attempt may be checked.
func (s *Service) recordFailure(tx store.Tx, source netip.Addr, name string, a attempt, reason string, now time.Time) error {
	if err := countSourceFailure(tx, source, a.source, now); err != nil {
		return err
	}
	by := Actor{Source: source}
	if a.person == nil {
		return s.record(tx, by, audit.SignInFailed, now, signInDetail{Reason: reason})
	}
	if err := s.record(tx, by, audit.SignInFailed, now, signInDetail{Account: name, Reason: reason}); err != nil {
		return err
	}
	if reason == reasonLocked || reason == reasonBreakGlassOnly {
		return nil
	}
	if a.person.breakGlass {
		_, err := tx.Exec(`UPDATE identity_account SET sign_in_failures = ?, failures_since = ? WHERE id = ?`,
			a.person.failures.count(now)+1, now.UnixNano(), name)
		return err
	}
	p := a.person.failures.add(now)
	lockedUntil := a.person.lockedUntil
	locks := p.count(now) >= accountLimit
	if locks {
		lockedUntil = now.Add(lockFor)
	}
	if _, err := tx.Exec(`UPDATE identity_account SET sign_in_failures = ?, failures_since = ?, locked_until = ? WHERE id = ?`,
		p.failures, p.since.UnixNano(), lockedUntil.UnixNano(), name); err != nil {
		return err
	}
	if !locks {
		return nil
	}
	return s.record(tx, by, audit.AccountLocked, now, signInDetail{Account: name, LockedUntil: lockedUntil.UTC()})
}

// inSlot runs fn while it holds one of the hash slots, or returns ctx's error when ctx ends
// first.
func (s *Service) inSlot(ctx context.Context, fn func() error) error {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.slots }()
	return fn()
}

// Session returns the person whose session has secret, or ErrUnauthenticated when no session
// has it, the session has ended, the person is disabled, or their provider sign-in is stale. It
// moves the session's last-seen time when that is more than sessionTouch old, and writes nothing
// otherwise.
func (s *Service) Session(ctx context.Context, secret string) (Actor, error) {
	hash := sha256.Sum256([]byte(secret))
	var account string
	var created, seen, signedIn int64
	var issuer sql.NullString
	var disabled bool
	var roles []Role
	err := s.db.Read(ctx, func(tx store.Tx) error {
		err := tx.QueryRow(`SELECT s.account_id, s.created_at, s.seen_at, a.disabled_at IS NOT NULL, l.issuer, coalesce(l.signed_in_at, 0)
			FROM identity_session s JOIN identity_account a ON a.id = s.account_id LEFT JOIN identity_provider_link l ON l.account_id = a.id
			WHERE s.hash = ?`, hash[:]).Scan(&account, &created, &seen, &disabled, &issuer, &signedIn)
		if err != nil {
			return err
		}
		roles, err = heldRoles(tx, account)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Actor{}, ErrUnauthenticated
	}
	if err != nil {
		return Actor{}, fmt.Errorf("identity: session: %w", err)
	}
	now := s.now()
	idle := now.Sub(time.Unix(0, seen))
	if disabled || idle >= sessionIdle || now.Sub(time.Unix(0, created)) >= MaxSessionAge || !s.fresh(issuer, signedIn, now) {
		return Actor{}, ErrUnauthenticated
	}
	if idle >= sessionTouch {
		err := s.db.Write(ctx, func(tx store.Tx) error {
			_, err := tx.Exec(`UPDATE identity_session SET seen_at = max(seen_at, ?) WHERE hash = ?`, now.UnixNano(), hash[:])
			return err
		})
		if err != nil {
			return Actor{}, fmt.Errorf("identity: session: %w", err)
		}
	}
	return Actor{ID: core.ActorID(account), Roles: roles}, nil
}

// SignOut ends the session that has secret. A secret that no session has changes nothing.
func (s *Service) SignOut(ctx context.Context, secret string) error {
	hash := sha256.Sum256([]byte(secret))
	return s.db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`DELETE FROM identity_session WHERE hash = ?`, hash[:])
		return err
	})
}

func validPassword(password string) error {
	if utf8.RuneCountInString(password) < minPassword {
		return fmt.Errorf("%w: a password needs at least %d characters", ErrInvalid, minPassword)
	}
	return nil
}

func (s *Service) hashPassword(ctx context.Context, password string) (string, error) {
	var hash string
	err := s.inSlot(ctx, func() error { hash = s.hasher.hash(password); return nil })
	return hash, err
}

// SetPassword sets the password of the person account, ends every session they have, and
// records password_changed. A caller with PermAdminister sets any local person's. Anyone else sets
// only their own, and gives current, which is checked as a sign-in from by.Source is. A wrong
// current password returns ErrForbidden, and so does a password that changed after current was
// checked. A person from a provider has no password here, and gets ErrInvalid. A source over its
// limit returns a *LimitedError.
func (s *Service) SetPassword(ctx context.Context, by Actor, account core.ConsumerID, current, password string) error {
	if err := validPassword(password); err != nil {
		return err
	}
	if !by.Can(PermAdminister) && by.ID != core.ActorID(account) {
		return fmt.Errorf("%w: only an administrator sets another person's password", ErrForbidden)
	}
	var linked bool
	err := s.db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM identity_provider_link WHERE account_id = ?)`, string(account)).Scan(&linked)
	})
	if err != nil {
		return fmt.Errorf("identity: set password: %w", err)
	}
	if linked {
		return fmt.Errorf("%w: %q signs in through a provider, which holds their password", ErrInvalid, account)
	}
	var checked string // the hash that current matched, or empty for an administrator
	if !by.Can(PermAdminister) {
		var err error
		checked, err = s.checkPassword(ctx, by.Source, string(account), current, nil)
		if errors.Is(err, ErrUnauthenticated) {
			return fmt.Errorf("%w: the current password is wrong", ErrForbidden)
		}
		if err != nil {
			return err
		}
	}
	hash, err := s.hashPassword(ctx, password)
	if err != nil {
		return err
	}
	return s.db.Write(ctx, func(tx store.Tx) error {
		res, err := tx.Exec(`UPDATE identity_account SET password_hash = ? WHERE id = ? AND kind = ? AND (? = '' OR password_hash = ?)`,
			hash, string(account), kindUser, checked, checked)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 && checked != "" {
			return fmt.Errorf("%w: the current password is wrong", ErrForbidden)
		}
		if n == 0 {
			return fmt.Errorf("person %q %w", account, ErrNotFound)
		}
		if _, err := tx.Exec(`DELETE FROM identity_session WHERE account_id = ?`, string(account)); err != nil {
			return err
		}
		return s.record(tx, by, audit.PasswordChanged, s.now(), signInDetail{Account: string(account)})
	})
}

// newSession starts a session for account at now, deletes every session that has ended, and
// returns the session's secret, which is stored only as its hash.
func newSession(tx store.Tx, account string, now time.Time) (string, error) {
	secret := randomSecret()
	hash := sha256.Sum256([]byte(secret))
	if _, err := tx.Exec(`DELETE FROM identity_session WHERE seen_at <= ? OR created_at <= ?`,
		now.Add(-sessionIdle).UnixNano(), now.Add(-MaxSessionAge).UnixNano()); err != nil {
		return "", err
	}
	_, err := tx.Exec(`INSERT INTO identity_session (hash, account_id, created_at, seen_at) VALUES (?, ?, ?, ?)`,
		hash[:], account, now.UnixNano(), now.UnixNano())
	return secret, err
}

// heldRoles returns the roles that account holds, sorted and without duplicates: the roles an
// administrator granted, and for a person from a provider, the roles that the provider's claims
// mapped to at their last sign-in (decision 3).
func heldRoles(tx store.Tx, account string) ([]Role, error) {
	rows, err := tx.Query(`SELECT role FROM identity_role WHERE account_id = ?
		UNION SELECT j.value FROM identity_provider_link l, json_each(l.claim_roles) j WHERE l.account_id = ?
		ORDER BY 1`, account, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := []Role{}
	for rows.Next() {
		var r Role
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	return roles, rows.Err()
}

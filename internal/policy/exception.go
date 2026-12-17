// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// ExceptionID is a UUIDv7 in its canonical text form.
type ExceptionID string

// ExceptionState is where an exception is in its life. Requested, approved, denied and revoked
// are stored. Expired is derived when an exception is read: an approved exception whose rule has
// expired.
type ExceptionState string

const (
	ExceptionRequested ExceptionState = "requested"
	ExceptionApproved  ExceptionState = "approved"
	ExceptionDenied    ExceptionState = "denied"
	ExceptionRevoked   ExceptionState = "revoked"
	ExceptionExpired   ExceptionState = "expired"
)

var exceptionStates = []ExceptionState{ExceptionRequested, ExceptionApproved, ExceptionDenied, ExceptionRevoked, ExceptionExpired}

// An exception's lifetime is counted from its approval (decision 4 of the sixth slice).
const (
	DefaultExceptionLife = 30 * 24 * time.Hour
	MinExceptionLife     = time.Minute
	MaxExceptionLife     = 90 * 24 * time.Hour
)

// A request may name at most MaxExceptionVersions versions and give a reason of at most
// MaxExceptionReason characters, and one person may hold at most MaxPendingExceptions requests
// that are not yet decided.
const (
	MaxExceptionVersions = 100
	MaxExceptionReason   = 2_000
	MaxPendingExceptions = 50
)

// exceptionOrigin prefixes the Origin of the rule that an approval writes.
const exceptionOrigin = "exception:"

// ExceptionRequest is what a person asks for: exact versions of one package in one repository.
type ExceptionRequest struct {
	RequestID string
	Repo      core.RepoID
	Package   string // in the ecosystem's normalized form
	Versions  []string
	Reason    string
	// ExpiresIn is the lifetime asked for, counted from approval. Zero is DefaultExceptionLife.
	ExpiresIn time.Duration
}

type Exception struct {
	RequestID string
	ID        ExceptionID
	Requester core.ConsumerID
	Repo      core.RepoID
	Package   core.PackageRef
	Versions  []string
	Reason    string
	ExpiresIn time.Duration // asked for
	// State is the state when the exception was read, Expired included.
	State       ExceptionState
	RequestedAt time.Time
	// DecidedBy approved or denied it.
	DecidedBy      core.ActorID
	DecidedAt      time.Time
	DecisionReason string
	// Expires and Rule are the approval's rule's.
	Expires      time.Time
	Rule         core.RuleID
	RevokedBy    core.ActorID
	RevokedAt    time.Time
	RevokeReason string
}

// stateAt is the state at t of x as stored: Expired for an approved exception whose rule no
// longer matches at t, the instant at which candidates drops it.
func (x Exception) stateAt(t time.Time) ExceptionState {
	if x.State == ExceptionApproved && !t.Before(x.Expires) {
		return ExceptionExpired
	}
	return x.State
}

// transition is one decision on an exception: the stored state that it moves, the state that it
// makes, and whether the requester may make it.
type transition struct {
	verb     string
	from, to ExceptionState
	self     bool
}

var (
	approve = transition{"approve", ExceptionRequested, ExceptionApproved, false}
	deny    = transition{"deny", ExceptionRequested, ExceptionDenied, false}
	revoke  = transition{"revoke", ExceptionApproved, ExceptionRevoked, true}
)

// exceptionChange is the Detail of the four exception events.
type exceptionChange struct {
	RequestID  string          `json:"request_id,omitzero"`
	Exception  ExceptionID     `json:"exception"`
	Generation uint64          `json:"generation,omitzero"`
	Repo       core.RepoID     `json:"repository,omitzero"`
	Ecosystem  core.Ecosystem  `json:"ecosystem,omitzero"`
	Package    string          `json:"package,omitzero"`
	Versions   []string        `json:"versions,omitzero"`
	Reason     string          `json:"reason,omitzero"`
	ExpiresIn  duration        `json:"expires_in,omitzero"`
	Rule       json.RawMessage `json:"rule,omitzero"`
}

// RequestException asks for an exception for requester, a person's consumer as identity's
// Consumer gives it. It decides each version for requester, and refuses a request that an
// exception could not change: a hard block, a malware finding whatever HardBlockClasses holds,
// or data that is not complete while the ecosystem fails closed. It refuses with ErrConflict a
// request for a version that the requester's pending request already names, and one past
// MaxPendingExceptions. It writes the request and its event in one transaction and leaves the
// policy generation, because it changes no rule.
func (s *Service) RequestException(ctx context.Context, requester core.Consumer, r ExceptionRequest) (Exception, error) {
	if requester.Kind != core.ConsumerUser {
		return Exception{}, invalid("only a person asks for an exception")
	}
	q, life, err := s.checkRequest(requester, r)
	if err != nil {
		return Exception{}, err
	}
	if err := s.checkEligibility(ctx, q, r.RequestID); err != nil {
		return Exception{}, err
	}
	x := Exception{
		ID: ExceptionID(uuid.NewV7().String()), Requester: requester.ID, RequestID: r.RequestID, Repo: r.Repo, Package: q.Package,
		Versions: slices.Clone(r.Versions), Reason: r.Reason, ExpiresIn: life, State: ExceptionRequested,
		RequestedAt: s.cfg.Now().UTC(),
	}
	versions, err := json.Marshal(x.Versions)
	if err != nil {
		return Exception{}, err
	}
	err = s.db.Write(ctx, func(tx store.Tx) error {
		if err := checkPending(tx, x); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO policy_exception (id, requester, repo, ecosystem, package, versions, reason, expires_in,
			requested_at, state, request_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			string(x.ID), string(x.Requester), string(x.Repo), string(x.Package.Ecosystem), x.Package.Name, string(versions),
			x.Reason, int64(x.ExpiresIn), x.RequestedAt.UnixNano(), string(x.State), x.RequestID)
		if err != nil {
			return err
		}
		return s.record(tx, core.ActorID(x.Requester), audit.ExceptionRequested, exceptionChange{
			Exception: x.ID, RequestID: x.RequestID, Repo: x.Repo, Ecosystem: x.Package.Ecosystem, Package: x.Package.Name,
			Versions: x.Versions, Reason: x.Reason, ExpiresIn: duration(x.ExpiresIn),
		})
	})
	if err != nil {
		return Exception{}, err
	}
	return x, nil
}

// checkPending refuses x with ErrConflict when its requester already holds a pending request for
// one of its versions of its package in its repository, or holds MaxPendingExceptions pending
// requests. It reads in the transaction that writes x, so two requests cannot both pass it.
func checkPending(tx store.Tx, x Exception) error {
	rows, err := tx.Query(`SELECT id, repo, package, versions FROM policy_exception WHERE requester = ? AND state = ?`,
		string(x.Requester), string(ExceptionRequested))
	if err != nil {
		return err
	}
	defer rows.Close()
	pending := 0
	for rows.Next() {
		var id, repo, pkg, doc string
		if err := rows.Scan(&id, &repo, &pkg, &doc); err != nil {
			return err
		}
		pending++
		if repo != string(x.Repo) || pkg != x.Package.Name {
			continue
		}
		var versions []string
		if err := json.Unmarshal([]byte(doc), &versions); err != nil {
			return fmt.Errorf("policy: exception %s's versions: %w", id, err)
		}
		for _, v := range x.Versions {
			if slices.Contains(versions, v) {
				return fmt.Errorf("%w: your request %s for %s %s in %s is already pending; wait for its decision", ErrConflict, id, x.Package.Name, v, x.Repo)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if pending >= MaxPendingExceptions {
		return fmt.Errorf("%w: you have %d pending exception requests, the most that one person may hold; wait for a decision on one", ErrConflict, pending)
	}
	return nil
}

// checkRequest checks r and returns the query that decides its versions for requester, and the
// lifetime asked for.
func (s *Service) checkRequest(requester core.Consumer, r ExceptionRequest) (Query, time.Duration, error) {
	eco, ok := s.cfg.Repos[r.Repo]
	switch {
	case !ok:
		return Query{}, 0, invalid("repository %q is not configured", r.Repo)
	case r.Package == "":
		return Query{}, 0, invalid("package is required")
	case strings.TrimSpace(r.Reason) == "":
		return Query{}, 0, invalid("reason is required")
	case utf8.RuneCountInString(r.Reason) > MaxExceptionReason:
		return Query{}, 0, invalid("reason is over %d characters", MaxExceptionReason)
	case len(r.Versions) == 0:
		return Query{}, 0, invalid("versions must list at least one exact version")
	case len(r.Versions) > MaxExceptionVersions:
		return Query{}, 0, invalid("versions lists %d versions, more than the %d that one request may name", len(r.Versions), MaxExceptionVersions)
	}
	if err := CheckName(eco, r.Package); err != nil {
		return Query{}, 0, err
	}
	life := cmp.Or(r.ExpiresIn, DefaultExceptionLife)
	if err := checkLife(life); err != nil {
		return Query{}, 0, err
	}
	if _, err := parseExact(eco, r.Versions); err != nil {
		return Query{}, 0, invalid("versions: %v", err)
	}
	q := Query{Consumer: requester, Repo: r.Repo, Package: core.PackageRef{Ecosystem: eco, Name: r.Package}}
	for i, v := range r.Versions {
		if slices.Contains(r.Versions[:i], v) {
			return Query{}, 0, invalid("versions lists %q twice", v)
		}
		q.Versions = append(q.Versions, core.VersionRef{Version: v})
	}
	return q, life, nil
}

func (s *Service) checkEligibility(ctx context.Context, q Query, requestID string) error {
	if requestID != "" {
		if q.Package.Ecosystem != core.Helm || len(q.Versions) != 1 {
			return invalid("request_id requires one Helm chart version")
		}
		owner := audit.Account{ID: q.Consumer.ID, Kind: core.ConsumerUser}
		pull, err := audit.LookupChartPull(ctx, s.db, requestID, owner, q.Repo, q.Package.Name, q.Versions[0].Version)
		if err != nil && !errors.Is(err, audit.ErrNotFound) {
			return err
		}
		ev := pull.Event
		if err != nil || ev.Kind != audit.ArtifactRefused || !ev.Decision.Enforced || ev.Decision.Effect != core.EffectBlock {
			return fmt.Errorf("chart refusal %w. Pull the chart again and use the new request ID", ErrNotFound)
		}
		if ev.Decision.Basis == core.ByHardBlock {
			return invalid("no exception overrides a hard block")
		}
		q.Consumer = ev.Consumer
		q.Versions = []core.VersionRef{pull.Version}
	}
	snap := s.Current()
	pd, err := s.DecideWith(ctx, snap, q)
	if err != nil {
		return err
	}
	failClosed := snap.terms(q).failure == core.FailClosed
	for _, d := range pd.Decisions {
		if requestID != "" && d.Data == core.Unavailable {
			return invalid("chart coverage is unavailable. Pull the chart again and use the new request ID")
		}
		if why := neverApplies(d, failClosed, q.Package.Ecosystem); why != "" {
			return invalid("%s %s cannot have an exception: %s", q.Package.Name, d.Version.Version, why)
		}
		if requestID != "" && (!d.Withhold() || d.Data != core.Complete) {
			return invalid("a chart exception requires a current chart block and complete image coverage. Pull the chart again")
		}
	}
	return nil
}

func checkLife(d time.Duration) error {
	if d < MinExceptionLife || d > MaxExceptionLife {
		return invalid("expires_in must be from %v to %v", MinExceptionLife, MaxExceptionLife)
	}
	return nil
}

// neverApplies gives the reason, led by its reason code, that an exception could not change
// decision d, or "" when it could. failClosed is the failure mode of the ecosystem eco. The data
// check reads d.Data and not the basis, because a severity block over stale data keeps its basis
// and would still fail closed once the exception's allow rule won.
func neverApplies(d core.Decision, failClosed bool, eco core.Ecosystem) string {
	for _, f := range d.Findings {
		if f.Class == core.Malware {
			return fmt.Sprintf("malware (%s), which no exception overrides", f.ID)
		}
	}
	switch {
	case d.Basis == core.ByHardBlock && d.Rule != "":
		return fmt.Sprintf("rule_block_hard (rule %s), and no exception overrides a hard block", d.Rule)
	case d.Basis == core.ByHardBlock:
		return fmt.Sprintf("%s, a hard-block class, and no exception overrides a hard block", d.Reason)
	case failClosed && d.Data != core.Complete:
		return fmt.Sprintf("unverified_%s, because its findings are %s and %s fails closed, which no exception waives", stateNames[d.Data], stateNames[d.Data], eco)
	}
	return ""
}

// ApproveException approves another person's requested exception. expiresIn, when not zero,
// shortens the lifetime asked for. In one transaction through change, it writes the rule that
// lets the requester install the versions, the exception's new state, and an event that holds
// the rule, and moves the policy generation.
func (s *Service) ApproveException(ctx context.Context, by identity.Actor, id ExceptionID, expiresIn time.Duration, reason string) (Exception, error) {
	if expiresIn != 0 {
		if err := checkLife(expiresIn); err != nil {
			return Exception{}, err
		}
	}
	var x Exception
	err := s.change(ctx, by, audit.ExceptionApproved, func(tx store.Tx, gen uint64) (any, error) {
		var err error
		if x, err = s.begin(tx, by, id, approve); err != nil {
			return nil, err
		}
		if x.RequestID != "" {
			q := Query{Consumer: core.Consumer{ID: x.Requester, Kind: core.ConsumerUser}, Repo: x.Repo, Package: x.Package}
			for _, v := range x.Versions {
				q.Versions = append(q.Versions, core.VersionRef{Version: v})
			}
			if err := s.checkEligibility(ctx, q, x.RequestID); err != nil {
				return nil, err
			}
		}
		life := x.ExpiresIn
		if expiresIn != 0 {
			if expiresIn > life {
				return nil, invalid("expires_in may only shorten the %v that the request asked for", life)
			}
			life = expiresIn
		}
		now := s.cfg.Now().UTC()
		r := core.Rule{
			ID: core.RuleID(uuid.NewV7().String()),
			Target: core.Target{Ecosystem: x.Package.Ecosystem, Repo: x.Repo, Name: core.NameMatch{Kind: core.NameExact, Value: x.Package.Name},
				Versions: core.VersionSet{Exact: x.Versions}},
			Scope:  core.Scope{Kind: core.ScopeConsumer, ID: string(x.Requester)},
			Action: core.Allow, Reason: x.Reason, Author: by.ID, Origin: exceptionOrigin + string(x.ID),
			Created: now, Expires: now.Add(life),
		}
		if err := s.checkRule(r); err != nil {
			return nil, err
		}
		doc, err := json.Marshal(RuleJSON(r))
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO policy_rule (id, rule) VALUES (?, ?)`, string(r.ID), string(doc)); err != nil {
			return nil, err
		}
		x.State, x.DecidedBy, x.DecidedAt, x.DecisionReason, x.Expires, x.Rule = ExceptionApproved, by.ID, now, reason, r.Expires, r.ID
		_, err = tx.Exec(`UPDATE policy_exception SET state = ?, decided_by = ?, decided_at = ?, decision_reason = ?, expires_at = ?,
			rule_id = ? WHERE id = ?`, string(x.State), string(by.ID), now.UnixNano(), reason, r.Expires.UnixNano(), string(r.ID), string(id))
		return exceptionChange{Exception: id, RequestID: x.RequestID, Generation: gen, ExpiresIn: duration(life), Reason: reason, Rule: doc}, err
	})
	if err != nil {
		return Exception{}, err
	}
	x.State = x.stateAt(s.cfg.Now())
	return x, nil
}

// DenyException denies another person's requested exception, with a reason. It changes no rule,
// so it leaves the policy generation.
func (s *Service) DenyException(ctx context.Context, by identity.Actor, id ExceptionID, reason string) (Exception, error) {
	if strings.TrimSpace(reason) == "" {
		return Exception{}, invalid("reason is required")
	}
	var x Exception
	err := s.db.Write(ctx, func(tx store.Tx) error {
		var err error
		if x, err = s.begin(tx, by, id, deny); err != nil {
			return err
		}
		now := s.cfg.Now().UTC()
		x.State, x.DecidedBy, x.DecidedAt, x.DecisionReason = ExceptionDenied, by.ID, now, reason
		_, err = tx.Exec(`UPDATE policy_exception SET state = ?, decided_by = ?, decided_at = ?, decision_reason = ? WHERE id = ?`,
			string(x.State), string(by.ID), now.UnixNano(), reason, string(id))
		if err != nil {
			return err
		}
		return s.record(tx, by.ID, audit.ExceptionDenied, exceptionChange{Exception: id, Reason: reason})
	})
	if err != nil {
		return Exception{}, err
	}
	return x, nil
}

// RevokeException revokes an approved exception, expired or not. In one transaction through
// change, it deletes the exception's rule and records an event that holds it, so the rule stops
// on the next request.
func (s *Service) RevokeException(ctx context.Context, by identity.Actor, id ExceptionID, reason string) (Exception, error) {
	var x Exception
	err := s.change(ctx, by, audit.ExceptionRevoked, func(tx store.Tx, gen uint64) (any, error) {
		var err error
		if x, err = s.begin(tx, by, id, revoke); err != nil {
			return nil, err
		}
		detail := exceptionChange{Exception: id, Generation: gen, Reason: reason}
		var doc string
		switch err := tx.QueryRow(`DELETE FROM policy_rule WHERE id = ? RETURNING rule`, string(x.Rule)).Scan(&doc); {
		case err == nil:
			detail.Rule = json.RawMessage(doc)
		case !errors.Is(err, sql.ErrNoRows):
			return nil, err
		}
		now := s.cfg.Now().UTC()
		x.State, x.RevokedBy, x.RevokedAt, x.RevokeReason = ExceptionRevoked, by.ID, now, reason
		_, err = tx.Exec(`UPDATE policy_exception SET state = ?, revoked_by = ?, revoked_at = ?, revoke_reason = ? WHERE id = ?`,
			string(x.State), string(by.ID), now.UnixNano(), reason, string(id))
		return detail, err
	})
	if err != nil {
		return Exception{}, err
	}
	return x, nil
}

// begin reads exception id inside tx and checks that by may move it by t: ErrNotFound for an
// unknown ID, identity.ErrForbidden for the requester's own approval or denial, and ErrConflict
// for a stored state that t does not move.
func (s *Service) begin(tx store.Tx, by identity.Actor, id ExceptionID, t transition) (Exception, error) {
	x, err := readException(tx, id)
	switch {
	case err != nil:
		return x, err
	case !t.self && x.Requester == core.ConsumerID(by.ID):
		return x, fmt.Errorf("%w: nobody may %s their own exception request", identity.ErrForbidden, t.verb)
	case x.State != t.from:
		return x, fmt.Errorf("%w: exception %q is %s, and only %s exceptions can be %s", ErrConflict, id, x.stateAt(s.cfg.Now()), t.from, t.to)
	}
	return x, nil
}

// Exception reads one exception, with its state now.
func (s *Service) Exception(ctx context.Context, id ExceptionID) (Exception, error) {
	var x Exception
	err := s.db.Read(ctx, func(tx store.Tx) (err error) {
		x, err = readException(tx, id)
		return err
	})
	if err != nil {
		return Exception{}, err
	}
	x.State = x.stateAt(s.cfg.Now())
	return x, nil
}

// Exceptions lists exceptions newest first, with each state now: requester's when it is set and
// everyone's otherwise, and only those in state when it is set.
func (s *Service) Exceptions(ctx context.Context, requester core.ConsumerID, state ExceptionState) ([]Exception, error) {
	if state != "" && !slices.Contains(exceptionStates, state) {
		return nil, invalid("state must be one of %s", joinStates(exceptionStates))
	}
	query, args := `SELECT `+exceptionColumns+` FROM policy_exception ORDER BY id DESC`, []any{}
	if requester != "" {
		query, args = `SELECT `+exceptionColumns+` FROM policy_exception WHERE requester = ? ORDER BY id DESC`, []any{string(requester)}
	}
	now := s.cfg.Now()
	out := []Exception{}
	err := s.db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := scanException(rows)
			if err != nil {
				return err
			}
			if x.State = x.stateAt(now); state == "" || x.State == state {
				out = append(out, x)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func joinStates(states []ExceptionState) string {
	names := make([]string, len(states))
	for i, st := range states {
		names[i] = string(st)
	}
	return strings.Join(names, ", ")
}

const exceptionColumns = `id, requester, repo, ecosystem, package, versions, reason, expires_in, requested_at, state,
	decided_by, decided_at, decision_reason, expires_at, rule_id, revoked_by, revoked_at, revoke_reason, request_id`

func readException(tx store.Tx, id ExceptionID) (Exception, error) {
	x, err := scanException(tx.QueryRow(`SELECT `+exceptionColumns+` FROM policy_exception WHERE id = ?`, string(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Exception{}, fmt.Errorf("exception %q %w", id, ErrNotFound)
	}
	return x, err
}

// scanException reads one row of exceptionColumns, with its stored state.
func scanException(row interface{ Scan(...any) error }) (Exception, error) {
	var (
		x                                                     Exception
		versions                                              string
		expiresIn, requestedAt, decidedAt, expiresAt, revoked int64
	)
	err := row.Scan(&x.ID, &x.Requester, &x.Repo, &x.Package.Ecosystem, &x.Package.Name, &versions, &x.Reason, &expiresIn,
		&requestedAt, &x.State, &x.DecidedBy, &decidedAt, &x.DecisionReason, &expiresAt, &x.Rule, &x.RevokedBy, &revoked,
		&x.RevokeReason, &x.RequestID)
	if err != nil {
		return Exception{}, err
	}
	if err := json.Unmarshal([]byte(versions), &x.Versions); err != nil {
		return Exception{}, fmt.Errorf("policy: stored exception %s: %w", x.ID, err)
	}
	x.ExpiresIn = time.Duration(expiresIn)
	x.RequestedAt, x.DecidedAt, x.Expires, x.RevokedAt = unixTime(requestedAt), unixTime(decidedAt), unixTime(expiresAt), unixTime(revoked)
	return x, nil
}

// unixTime is the UTC time of Unix nanoseconds ns, and the zero time for 0, which a column holds
// until its event happens.
func unixTime(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

// ExceptionJSON is an Exception in its JSON form, for the API. State is the state when it was
// read, and a field with no value is left out.
type ExceptionJSON Exception

type exceptionDoc struct {
	RequestID      string          `json:"request_id,omitzero"`
	ID             ExceptionID     `json:"id"`
	Requester      core.ConsumerID `json:"requester"`
	Repo           core.RepoID     `json:"repository"`
	Ecosystem      core.Ecosystem  `json:"ecosystem"`
	Package        string          `json:"package"`
	Versions       []string        `json:"versions"`
	Reason         string          `json:"reason"`
	ExpiresIn      duration        `json:"expires_in"`
	State          ExceptionState  `json:"state"`
	RequestedAt    time.Time       `json:"requested_at"`
	DecidedBy      core.ActorID    `json:"decided_by,omitzero"`
	DecidedAt      time.Time       `json:"decided_at,omitzero"`
	DecisionReason string          `json:"decision_reason,omitzero"`
	Expires        time.Time       `json:"expires_at,omitzero"`
	Rule           core.RuleID     `json:"rule,omitzero"`
	RevokedBy      core.ActorID    `json:"revoked_by,omitzero"`
	RevokedAt      time.Time       `json:"revoked_at,omitzero"`
	RevokeReason   string          `json:"revoke_reason,omitzero"`
}

func (x ExceptionJSON) MarshalJSON() ([]byte, error) {
	return json.Marshal(exceptionDoc{
		ID: x.ID, Requester: x.Requester, RequestID: x.RequestID, Repo: x.Repo, Ecosystem: x.Package.Ecosystem, Package: x.Package.Name,
		Versions: x.Versions, Reason: x.Reason, ExpiresIn: duration(x.ExpiresIn), State: x.State, RequestedAt: x.RequestedAt,
		DecidedBy: x.DecidedBy, DecidedAt: x.DecidedAt, DecisionReason: x.DecisionReason, Expires: x.Expires, Rule: x.Rule,
		RevokedBy: x.RevokedBy, RevokedAt: x.RevokedAt, RevokeReason: x.RevokeReason,
	})
}

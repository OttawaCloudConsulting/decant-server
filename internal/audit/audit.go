// SPDX-License-Identifier: AGPL-3.0-or-later

// Package audit records decision and control-plane events in audit_event. Decision events go
// through one group-commit writer per process. Control-plane events are written inside the
// transaction of the change they describe.
package audit

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
	"uuid"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// EventID is a UUIDv7 in its canonical text form. Inserts are idempotent on it, so a caller
// that retries an event must reuse its ID.
type EventID string

func NewEventID() EventID {
	return EventID(uuid.NewV7().String())
}

// Kind is stored as text, so its values must never change.
type Kind string

const (
	AuditExported          Kind = "audit_exported"
	ArtifactServed         Kind = "artifact_served"
	ArtifactRefused        Kind = "artifact_refused"
	BlobDenied             Kind = "blob_denied"
	MetadataFiltered       Kind = "metadata_filtered"
	AdvisoryFeedServed     Kind = "advisory_feed_served"
	RuleChanged            Kind = "rule_changed"
	SettingsChanged        Kind = "settings_changed"
	TokenChanged           Kind = "token_changed"
	ServiceAccountCreated  Kind = "service_account_created"
	AnonymousAccessChanged Kind = "anonymous_access_changed"
	UserCreated            Kind = "user_created"
	UserDeleted            Kind = "user_deleted"
	UserRenamed            Kind = "user_display_name_changed"
	UserRolesChanged       Kind = "user_roles_changed"
	UserDisabled           Kind = "user_disabled"
	SignIn                 Kind = "sign_in"
	SignInFailed           Kind = "sign_in_failed"
	AccountLocked          Kind = "account_locked"
	PasswordChanged        Kind = "password_changed"
	BootstrapCompleted     Kind = "bootstrap_completed"
	BootstrapReopened      Kind = "bootstrap_reopened"
	BreakGlassChanged      Kind = "break_glass_changed"
	BreakGlassUsed         Kind = "break_glass_used"
	LocalSignInChanged     Kind = "local_sign_in_changed"
	ExceptionRequested     Kind = "exception_requested"
	ExceptionApproved      Kind = "exception_approved"
	ExceptionDenied        Kind = "exception_denied"
	ExceptionRevoked       Kind = "exception_revoked"
)

func (k Kind) valid() bool {
	switch k {
	case AuditExported, ArtifactServed, ArtifactRefused, BlobDenied, MetadataFiltered, AdvisoryFeedServed, RuleChanged, SettingsChanged, TokenChanged,
		AnonymousAccessChanged, ServiceAccountCreated, UserCreated, UserDeleted, UserRenamed, UserRolesChanged, UserDisabled,
		SignIn, SignInFailed, AccountLocked, PasswordChanged, BootstrapCompleted, BootstrapReopened, BreakGlassChanged,
		BreakGlassUsed, LocalSignInChanged, ExceptionRequested, ExceptionApproved, ExceptionDenied, ExceptionRevoked:
		return true
	}
	return false
}

type Event struct {
	// ID is minted when empty.
	ID        EventID
	RequestID string
	// At is set to the current time when zero.
	At       time.Time
	Kind     Kind
	Consumer core.Consumer // decision events
	Actor    core.ActorID  // control-plane events
	// Source is the client's address of a control-plane event. It is written to the source
	// column when Consumer has no source.
	Source   netip.Addr
	Repo     core.RepoID
	Package  core.PackageRef
	Version  string
	Decision DecisionFacts
	// Detail is kind-specific JSON, such as a MetadataDetail.
	Detail json.RawMessage
}

// DecisionFacts are the facts that decided a version, copied into the event so that explaining
// it later never depends on re-running Decide against data that may have changed.
type DecisionFacts struct {
	Effect      core.Effect     `json:"effect,omitzero"`
	Enforced    bool            `json:"enforced,omitzero"`
	Basis       core.Basis      `json:"basis,omitzero"`
	Reason      core.ReasonCode `json:"reason,omitzero"`
	Rule        core.RuleID     `json:"rule,omitzero"`
	FindingIDs  []string        `json:"finding_ids,omitzero"`
	TopSeverity core.Severity   `json:"top_severity,omitzero"`
	PolicyGen   uint64          `json:"policy_gen,omitzero"`
	FindingsGen uint64          `json:"findings_gen,omitzero"`
}

// MetadataDetail is the Detail of a MetadataFiltered event. It is lossless: every withheld or
// passed-through version is listed, grouped by identical outcome, so a hidden version can be
// explained exactly after advisories or rules change.
type MetadataDetail struct {
	Listed        int            `json:"listed"`
	Withheld      int            `json:"withheld"`
	PassedThrough int            `json:"passed_through"`
	Groups        []OutcomeGroup `json:"groups"`
}

type OutcomeGroup struct {
	Facts    DecisionFacts `json:"facts"`
	Versions []string      `json:"versions"`
}

// Receipt proves an event is durable. gateway needs one before it sends a response byte.
type Receipt struct{ EventID EventID }

type Recorder interface {
	// Record submits a decision event to the process's group-commit writer and waits until the
	// batch holding it has committed. It fails at once when the queue is full.
	Record(ctx context.Context, ev Event) (Receipt, error)
	// RecordTx writes a control-plane event inside the caller's transaction.
	RecordTx(tx store.Tx, ev Event) error
}

var (
	ErrQueueFull = errors.New("audit: queue full")
	ErrClosed    = errors.New("audit: recorder closed")
	ErrNotFound  = errors.New("audit: event not found")
)

var schema = store.Schema{Owner: "audit", Migrations: []string{`
CREATE TABLE audit_event (
	id              TEXT NOT NULL PRIMARY KEY,
	request_id      TEXT NOT NULL,
	at              INTEGER NOT NULL, -- Unix time in nanoseconds
	kind            TEXT NOT NULL,
	consumer_id     TEXT NOT NULL,
	consumer_kind   INTEGER NOT NULL,
	credential_id   TEXT NOT NULL,
	consumer_groups TEXT,             -- JSON array
	source          TEXT NOT NULL,
	actor           TEXT NOT NULL,
	repo            TEXT NOT NULL,
	ecosystem       TEXT NOT NULL,
	package         TEXT NOT NULL,
	version         TEXT NOT NULL,
	effect          INTEGER NOT NULL,
	enforced        INTEGER NOT NULL,
	basis           INTEGER NOT NULL,
	reason          TEXT NOT NULL,
	rule_id         TEXT NOT NULL,
	finding_ids     TEXT,             -- JSON array
	top_severity    INTEGER NOT NULL,
	policy_gen      INTEGER NOT NULL,
	findings_gen    INTEGER NOT NULL,
	detail          TEXT
) STRICT;
CREATE INDEX audit_event_request ON audit_event (request_id);
`, `
CREATE INDEX audit_event_consumer_at ON audit_event (consumer_id, at);
CREATE INDEX audit_event_package_at ON audit_event (ecosystem, package, at);
CREATE INDEX audit_event_refused_at ON audit_event (at) WHERE effect = 3 AND enforced = 1;
CREATE INDEX audit_event_fail_open_at ON audit_event (at) WHERE basis = 4 AND effect <> 3;
CREATE TABLE audit_daily (
	day          INTEGER NOT NULL, -- at in nanoseconds divided by 86,400,000,000,000: a UTC day
	ecosystem    TEXT NOT NULL,
	effect       INTEGER NOT NULL,
	enforced     INTEGER NOT NULL,
	basis        INTEGER NOT NULL,
	reason       TEXT NOT NULL,
	top_severity INTEGER NOT NULL,
	events       INTEGER NOT NULL,
	PRIMARY KEY (day, ecosystem, effect, enforced, basis, reason, top_severity)
) STRICT, WITHOUT ROWID;
CREATE TABLE audit_pulled (
	consumer_kind   INTEGER NOT NULL,
	consumer_id     TEXT NOT NULL,
	credential_id   TEXT NOT NULL,
	repo            TEXT NOT NULL,
	ecosystem       TEXT NOT NULL,
	package         TEXT NOT NULL,
	version         TEXT NOT NULL,
	first_at        INTEGER NOT NULL,
	last_served_at  INTEGER NOT NULL, -- 0 when never served
	last_refused_at INTEGER NOT NULL, -- 0 when never refused
	served          INTEGER NOT NULL,
	refused         INTEGER NOT NULL,
	PRIMARY KEY (consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version)
) STRICT, WITHOUT ROWID;
INSERT INTO audit_daily (day, ecosystem, effect, enforced, basis, reason, top_severity, events)
	SELECT at / 86400000000000, ecosystem, effect, enforced, basis, reason, top_severity, count(*)
	FROM audit_event WHERE kind IN ('artifact_served', 'artifact_refused')
	GROUP BY 1, 2, 3, 4, 5, 6, 7;
INSERT INTO audit_pulled (consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version,
		first_at, last_served_at, last_refused_at, served, refused)
	SELECT consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version, min(at),
		coalesce(max(iif(kind = 'artifact_served', at, NULL)), 0), coalesce(max(iif(kind = 'artifact_refused', at, NULL)), 0),
		sum(kind = 'artifact_served'), sum(kind = 'artifact_refused')
	FROM audit_event WHERE kind IN ('artifact_served', 'artifact_refused')
	GROUP BY 1, 2, 3, 4, 5, 6, 7;
`, `
CREATE TABLE audit_served_version (
	ecosystem      TEXT NOT NULL,
	package        TEXT NOT NULL,
	version        TEXT NOT NULL,
	last_served_at INTEGER NOT NULL,
	PRIMARY KEY (ecosystem, package, version)
) STRICT, WITHOUT ROWID;
CREATE INDEX audit_served_version_at ON audit_served_version (last_served_at);
INSERT INTO audit_served_version (ecosystem, package, version, last_served_at)
	SELECT ecosystem, package, version, max(last_served_at)
	FROM audit_pulled WHERE last_served_at > 0
	GROUP BY 1, 2, 3;
`, `
CREATE INDEX audit_event_at_id ON audit_event (at, id);
`, retentionSchema}}

const columns = `id, request_id, at, kind, consumer_id, consumer_kind, credential_id, consumer_groups,
	source, actor, repo, ecosystem, package, version, effect, enforced, basis, reason, rule_id,
	finding_ids, top_severity, policy_gen, findings_gen, detail`

const insertEvent = `INSERT INTO audit_event (` + columns + `)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT (id) DO NOTHING`

// encode fills in ev's ID and time when unset, checks it, and returns its insert arguments. It
// runs on the caller's goroutine, so an event that cannot be written never joins a batch.
func encode(ev *Event) ([]any, error) {
	if !ev.Kind.valid() {
		return nil, fmt.Errorf("audit: unknown event kind %q", ev.Kind)
	}
	if len(ev.Detail) > 0 && !json.Valid(ev.Detail) {
		return nil, errors.New("audit: detail is not valid JSON")
	}
	groups, err := jsonList(ev.Consumer.Groups)
	if err != nil {
		return nil, err
	}
	findingIDs, err := jsonList(ev.Decision.FindingIDs)
	if err != nil {
		return nil, err
	}
	if ev.ID == "" {
		ev.ID = NewEventID()
	}
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	var source string
	if src := cmp.Or(ev.Consumer.Source, ev.Source); src.IsValid() {
		source = src.String()
	}
	var detail any
	if len(ev.Detail) > 0 {
		detail = string(ev.Detail)
	}
	d := ev.Decision
	return []any{
		string(ev.ID), ev.RequestID, ev.At.UnixNano(), string(ev.Kind),
		string(ev.Consumer.ID), int64(ev.Consumer.Kind), string(ev.Consumer.Credential), groups, source,
		string(ev.Actor), string(ev.Repo), string(ev.Package.Ecosystem), ev.Package.Name, ev.Version,
		int64(d.Effect), d.Enforced, int64(d.Basis), string(d.Reason), string(d.Rule), findingIDs,
		int64(d.TopSeverity), int64(d.PolicyGen), int64(d.FindingsGen), detail,
	}, nil
}

// jsonList returns nil for an empty list, which is stored as NULL.
func jsonList[S ~[]E, E ~string](s S) (any, error) {
	if len(s) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

// The rollup upserts take insertEvent's arguments and name each by its position in columns: ?3
// is at, ?4 kind, ?5 to ?7 the consumer and credential, ?11 to ?14 the repository, package and
// version, ?15 to ?18 effect, enforced, basis and reason, and ?21 top_severity.
const (
	upsertDaily = `INSERT INTO audit_daily (day, ecosystem, effect, enforced, basis, reason, top_severity, events)
	VALUES (?3 / 86400000000000, ?12, ?15, ?16, ?17, ?18, ?21, 1)
	ON CONFLICT (day, ecosystem, effect, enforced, basis, reason, top_severity) DO UPDATE SET events = events + 1`

	upsertPulled = `INSERT INTO audit_pulled (consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version,
		first_at, last_served_at, last_refused_at, served, refused)
	VALUES (?6, ?5, ?7, ?11, ?12, ?13, ?14, ?3, iif(?4 = 'artifact_served', ?3, 0), iif(?4 = 'artifact_refused', ?3, 0),
		?4 = 'artifact_served', ?4 = 'artifact_refused')
	ON CONFLICT (consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version) DO UPDATE SET
		first_at = min(first_at, excluded.first_at),
		last_served_at = max(last_served_at, excluded.last_served_at),
		last_refused_at = max(last_refused_at, excluded.last_refused_at),
		served = served + excluded.served,
		refused = refused + excluded.refused`

	upsertServedVersion = `INSERT INTO audit_served_version (ecosystem, package, version, last_served_at)
	VALUES (?12, ?13, ?14, ?3)
	ON CONFLICT (ecosystem, package, version) DO UPDATE SET last_served_at = max(last_served_at, excluded.last_served_at)`
)

// insert writes each row of encode's arguments that is not already there, and adds each new
// artifact event to the rollups in the same transaction. A retried event inserts nothing, so it
// is never counted twice.
func insert(tx store.Tx, rows ...[]any) error {
	stmt, err := tx.Prepare(insertEvent)
	if err != nil {
		return err
	}
	var daily, pulled, servedVer *sql.Stmt
	for _, args := range rows {
		res, err := stmt.Exec(args...)
		if err != nil {
			return err
		}
		added, err := res.RowsAffected()
		if err != nil {
			return err
		}
		kind := Kind(args[3].(string))
		if added == 0 || kind != ArtifactServed && kind != ArtifactRefused {
			continue
		}
		if daily == nil {
			if daily, err = tx.Prepare(upsertDaily); err != nil {
				return err
			}
			if pulled, err = tx.Prepare(upsertPulled); err != nil {
				return err
			}
			if servedVer, err = tx.Prepare(upsertServedVersion); err != nil {
				return err
			}
		}
		if _, err := daily.Exec(args...); err != nil {
			return err
		}
		if _, err := pulled.Exec(args...); err != nil {
			return err
		}
		if kind == ArtifactServed {
			if _, err := servedVer.Exec(args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// SPDX-License-Identifier: AGPL-3.0-or-later

// Package policy owns rules and settings, and Decide, the one function that turns findings and
// policy into decisions. Every change writes its rows, the next policy generation and its audit
// event in one transaction, then swaps the in-memory Snapshot that Decide reads.
package policy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

var (
	// ErrInvalid and ErrNotFound wrap a message that is safe to show the caller.
	ErrInvalid  = errors.New("invalid request")
	ErrNotFound = errors.New("not found")
	// ErrConflict means the policy generation moved after the caller read it.
	ErrConflict = errors.New("conflict")
)

// policy_state has one row, written by the first change. Until then the generation is 0 and the
// settings are Defaults(). settings is NULL until the first PutSettings. Rows hold the JSON form
// of RuleJSON and SettingsJSON. Migration 2 adds the exception requests (extension E10).
var schema = store.Schema{Owner: "policy", Migrations: []string{`
CREATE TABLE policy_state (
	id       INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
	gen      INTEGER NOT NULL,
	settings TEXT
) STRICT;
CREATE TABLE policy_rule (
	id   TEXT NOT NULL PRIMARY KEY, -- UUIDv7
	rule TEXT NOT NULL
) STRICT;
`, `
CREATE TABLE policy_exception (
	id              TEXT NOT NULL PRIMARY KEY,  -- UUIDv7
	requester       TEXT NOT NULL,              -- the person, and the rule's consumer scope
	repo            TEXT NOT NULL,
	ecosystem       TEXT NOT NULL,
	package         TEXT NOT NULL,              -- in the ecosystem's normalized form
	versions        TEXT NOT NULL,              -- JSON array of exact versions
	reason          TEXT NOT NULL,
	expires_in      INTEGER NOT NULL,           -- the requested lifetime in nanoseconds, counted from approval
	requested_at    INTEGER NOT NULL,           -- Unix time in nanoseconds, as every time below
	state           TEXT NOT NULL CHECK (state IN ('requested', 'approved', 'denied', 'revoked')),
	decided_by      TEXT NOT NULL DEFAULT '',   -- who approved or denied it
	decided_at      INTEGER NOT NULL DEFAULT 0,
	decision_reason TEXT NOT NULL DEFAULT '',
	expires_at      INTEGER NOT NULL DEFAULT 0, -- the rule's expiry, set by approval
	rule_id         TEXT NOT NULL DEFAULT '',   -- the rule that approval wrote; revocation deletes it
	revoked_by      TEXT NOT NULL DEFAULT '',
	revoked_at      INTEGER NOT NULL DEFAULT 0,
	revoke_reason   TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX policy_exception_requester ON policy_exception (requester, id);
`, `
ALTER TABLE policy_exception ADD COLUMN request_id TEXT NOT NULL DEFAULT '';
`}}

// Defaults are the settings until the first PutSettings. Hard blocks and precedence follow the
// design doc's policy model, and the thresholds its example. Fail-open and the 24-hour default
// MaxDataAge are the first vertical slice's proposals. The empty ecosystem key is the default for
// every ecosystem without its own entry. Each ecosystem's own MaxDataAge comes from its OSV
// history, as section 3.5 of docs/go-core-architecture.md gives.
func Defaults() core.Settings {
	const day = 24 * time.Hour
	return core.Settings{
		HardBlockClasses: []core.FindingClass{core.Malware},
		Thresholds:       map[core.Ecosystem]core.Thresholds{"": {BlockAt: core.SeverityHigh, WarnAt: core.SeverityMedium}},
		Precedence:       core.Precedence{core.MoreSpecificTarget, core.NarrowerScope, core.BlockOverAllow, core.NewerRule},
		FailureMode:      map[core.Ecosystem]core.FailureMode{"": core.FailOpen},
		MaxDataAge:       map[core.Ecosystem]time.Duration{"": day, "maven": 7 * day, "nuget": 11 * day},
		ReportOnly:       map[core.RepoID]bool{},
	}
}

type Config struct {
	// Repos maps each configured repository to its ecosystem. Rules, report-only settings and
	// queries may name only these.
	Repos map[core.RepoID]core.Ecosystem
	// Findings returns the findings source for an ecosystem. Default findings.For.
	Findings func(core.Ecosystem) findings.Source
	// Now stamps new rules. Default time.Now.
	Now func() time.Time
}

type Service struct {
	db  *store.DB
	rec audit.Recorder
	cfg Config
	// mu holds each change from its write through its swap, so snapshots replace each other in
	// commit order.
	mu   sync.Mutex
	snap atomic.Pointer[Snapshot]
}

// New applies the policy schema to db and loads the current snapshot. rec records every change
// inside the transaction that makes it.
func New(ctx context.Context, db *store.DB, rec audit.Recorder, cfg Config) (*Service, error) {
	if cfg.Findings == nil {
		cfg.Findings = findings.For
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	cfg.Repos = maps.Clone(cfg.Repos)
	if err := db.Migrate(ctx, schema); err != nil {
		return nil, err
	}
	s := &Service{db: db, rec: rec, cfg: cfg}
	var snap *Snapshot
	err := db.Read(ctx, func(tx store.Tx) (err error) {
		snap, err = load(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.snap.Store(snap)
	return s, nil
}

// Current returns the snapshot that Decide uses now.
func (s *Service) Current() *Snapshot { return s.snap.Load() }

// MaxDataAge is the current limit for ecosystem e, for findings sources that judge their own
// data's age.
func (s *Service) MaxDataAge(e core.Ecosystem) time.Duration { return s.Current().maxDataAge(e) }

// maxDataAge is e's own entry, or the default.
func (s *Snapshot) maxDataAge(e core.Ecosystem) time.Duration {
	if age, ok := s.settings.MaxDataAge[e]; ok {
		return age
	}
	return s.settings.MaxDataAge[""]
}

// ruleChange is the Detail of a RuleChanged event.
type ruleChange struct {
	Action     string          `json:"action"` // "created" or "deleted"
	Generation uint64          `json:"generation"`
	Rule       json.RawMessage `json:"rule"`
}

// settingsChange is the Detail of a SettingsChanged event.
type settingsChange struct {
	Generation uint64          `json:"generation"`
	Settings   json.RawMessage `json:"settings"`
}

// PutRule adds r and returns it as stored. The service assigns its ID, Author, Origin and
// Created, so r must leave them unset.
func (s *Service) PutRule(ctx context.Context, by identity.Actor, r core.Rule) (core.Rule, error) {
	if r.ID != "" || r.Author != "" || r.Origin != "" || !r.Created.IsZero() {
		return core.Rule{}, fmt.Errorf("%w: id, author, origin and created are set by the server", ErrInvalid)
	}
	r.ID = core.RuleID(uuid.NewV7().String())
	r.Author, r.Origin, r.Created = by.ID, "manual", s.cfg.Now().UTC()
	if err := s.checkRule(r); err != nil {
		return core.Rule{}, err
	}
	doc, err := json.Marshal(RuleJSON(r))
	if err != nil {
		return core.Rule{}, err
	}
	err = s.change(ctx, by, audit.RuleChanged, func(tx store.Tx, gen uint64) (any, error) {
		_, err := tx.Exec(`INSERT INTO policy_rule (id, rule) VALUES (?, ?)`, string(r.ID), string(doc))
		return ruleChange{"created", gen, doc}, err
	})
	if err != nil {
		return core.Rule{}, err
	}
	return r, nil
}

// DeleteRule removes a rule. Its audit event keeps the whole rule, so a decision that named it
// can still be explained. It refuses an exception's rule with ErrConflict, because only a
// revocation of the exception removes that rule.
func (s *Service) DeleteRule(ctx context.Context, by identity.Actor, id core.RuleID) error {
	return s.change(ctx, by, audit.RuleChanged, func(tx store.Tx, gen uint64) (any, error) {
		var doc string
		err := tx.QueryRow(`DELETE FROM policy_rule WHERE id = ? RETURNING rule`, string(id)).Scan(&doc)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("rule %q %w", id, ErrNotFound)
		}
		if err != nil {
			return nil, err
		}
		var r RuleJSON
		if err := json.Unmarshal([]byte(doc), &r); err != nil {
			return nil, fmt.Errorf("policy: stored rule %s: %w", id, err)
		}
		if x, ok := strings.CutPrefix(r.Origin, exceptionOrigin); ok {
			return nil, fmt.Errorf("%w: rule %q is exception %s's; revoke the exception instead", ErrConflict, id, x)
		}
		return ruleChange{"deleted", gen, json.RawMessage(doc)}, nil
	})
}

// PutSettings replaces the settings that the caller read at generation read. It returns
// ErrConflict and changes nothing when the generation has moved since, so a caller that compared
// st with the settings it read never overwrites a change that landed after its read.
func (s *Service) PutSettings(ctx context.Context, by identity.Actor, read uint64, st core.Settings) error {
	if err := s.checkSettings(st); err != nil {
		return err
	}
	doc, err := json.Marshal(SettingsJSON(st))
	if err != nil {
		return err
	}
	return s.change(ctx, by, audit.SettingsChanged, func(tx store.Tx, gen uint64) (any, error) {
		if gen-1 != read {
			return nil, fmt.Errorf("%w: the policy generation is %d, not %d; read the settings again", ErrConflict, gen-1, read)
		}
		_, err := tx.Exec(`UPDATE policy_state SET settings = ? WHERE id = 1`, string(doc))
		return settingsChange{gen, doc}, err
	})
}

// change bumps the generation, runs apply and records its audit event, all in one transaction,
// then swaps in the snapshot that transaction committed. A failed commit leaves Current as it was.
func (s *Service) change(ctx context.Context, by identity.Actor, kind audit.Kind, apply func(tx store.Tx, gen uint64) (any, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var next *Snapshot
	err := s.db.Write(ctx, func(tx store.Tx) error {
		var gen uint64
		err := tx.QueryRow(`INSERT INTO policy_state (id, gen) VALUES (1, 1)
			ON CONFLICT (id) DO UPDATE SET gen = gen + 1 RETURNING gen`).Scan(&gen)
		if err != nil {
			return err
		}
		detail, err := apply(tx, gen)
		if err != nil {
			return err
		}
		if err := s.record(tx, by.ID, kind, detail); err != nil {
			return err
		}
		next, err = load(tx)
		return err
	})
	if err != nil {
		return err
	}
	s.snap.Store(next)
	return nil
}

// record writes one control-plane event of kind, by actor, with detail in its JSON form, inside
// tx.
func (s *Service) record(tx store.Tx, actor core.ActorID, kind audit.Kind, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	return s.rec.RecordTx(tx, audit.Event{Kind: kind, Actor: actor, Detail: b})
}

func load(tx store.Tx) (*Snapshot, error) {
	var (
		gen      uint64
		settings sql.NullString
	)
	err := tx.QueryRow(`SELECT gen, settings FROM policy_state WHERE id = 1`).Scan(&gen, &settings)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	st := Defaults()
	if settings.Valid {
		var sj SettingsJSON
		if err := json.Unmarshal([]byte(settings.String), &sj); err != nil {
			return nil, fmt.Errorf("policy: stored settings: %w", err)
		}
		st = core.Settings(sj)
	}
	rows, err := tx.Query(`SELECT id, rule FROM policy_rule ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []core.Rule
	for rows.Next() {
		var id, doc string
		if err := rows.Scan(&id, &doc); err != nil {
			return nil, err
		}
		var r RuleJSON
		if err := json.Unmarshal([]byte(doc), &r); err != nil {
			return nil, fmt.Errorf("policy: stored rule %s: %w", id, err)
		}
		rules = append(rules, core.Rule(r))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return newSnapshot(gen, st, rules)
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

// CheckName refuses a name that no package of ecosystem e is asked about. Decide is asked about a
// package by its normalized name, so a name must be in the form that e's core.NameRule gives,
// and ASCII when the rule says so.
func CheckName(e core.Ecosystem, name string) error {
	if core.NameRules[e].ASCII && strings.ContainsFunc(name, func(r rune) bool { return r >= utf8.RuneSelf }) {
		return invalid("%s name %q is not ASCII", e, name)
	}
	if n := e.NormalizeName(name); n != name {
		return invalid("%s name %q is not in normalized form; use %q", e, name, n)
	}
	return nil
}

// checkRule accepts a rule that Decide can match exactly: every enum set, IDs where the scope
// and name kinds need them, a known ecosystem and repository, a name that CheckName accepts for
// the ecosystem the rule targets, and versions whose every exact version and bound parses.
// Versions other than all need target.ecosystem. OCI digests have equality only.
func (s *Service) checkRule(r core.Rule) error {
	t, v := r.Target, r.Target.Versions
	switch {
	case !valid(actionNames, r.Action):
		return invalid("action must be one of %s", oneOf(actionNames))
	case !valid(scopeNames, r.Scope.Kind):
		return invalid("scope.kind must be one of %s", oneOf(scopeNames))
	case (r.Scope.ID == "") != (r.Scope.Kind == core.ScopeEveryone || r.Scope.Kind == core.ScopeAnonymous):
		return invalid("scope.id is required for group, consumer and credential scopes, and not allowed otherwise")
	case !valid(nameKindNames, t.Name.Kind):
		return invalid("target.name.kind must be one of %s", oneOf(nameKindNames))
	case (t.Name.Value == "") != (t.Name.Kind == core.NameAny):
		return invalid("target.name.value is required for exact and prefix names, and not allowed for any")
	case t.Ecosystem != "" && !slices.Contains(slices.Collect(maps.Values(s.cfg.Repos)), t.Ecosystem):
		return invalid("target.ecosystem %q has no configured repository", t.Ecosystem)
	case !r.Expires.IsZero() && !r.Expires.After(r.Created):
		return invalid("expires must be in the future")
	}
	eco := t.Ecosystem
	if t.Repo != "" {
		repoEco, ok := s.cfg.Repos[t.Repo]
		switch {
		case !ok:
			return invalid("target.repository %q is not configured", t.Repo)
		case eco != "" && eco != repoEco:
			return invalid("target.repository %q holds %s packages, not %s", t.Repo, repoEco, eco)
		}
		eco = repoEco
	}
	if err := CheckName(eco, t.Name.Value); err != nil {
		return err
	}
	if v.All {
		if len(v.Exact) > 0 || len(v.Ranges) > 0 {
			return invalid("target.versions sets all, so it may not list exact versions or ranges")
		}
		return nil
	}
	if len(v.Exact) == 0 && len(v.Ranges) == 0 {
		return invalid("target.versions must set all, or list exact versions or ranges")
	}
	if t.Ecosystem == "" {
		return invalid("target.versions other than all need target.ecosystem")
	}
	if _, err := parseExact(t.Ecosystem, v.Exact); err != nil {
		return invalid("target.versions.exact: %v", err)
	}
	if len(v.Ranges) == 0 {
		return nil
	}
	c, ok := vercmp.For(t.Ecosystem)
	if !ok {
		return invalid("target.versions.ranges: %s does not support version ranges", t.Ecosystem)
	}
	for _, rg := range v.Ranges {
		if rg == (core.VersionRange{}) {
			return invalid("target.versions.ranges: a range needs a bound; use all for every version")
		}
		if rg.Fixed != "" && rg.LastAffected != "" {
			return invalid("target.versions.ranges: a range sets fixed or last_affected, not both")
		}
		for _, b := range []string{rg.Introduced, rg.Fixed, rg.LastAffected} {
			if _, err := c.Parse(b); b != "" && err != nil {
				return invalid("target.versions.ranges: %v", err)
			}
		}
	}
	return nil
}

// checkSettings accepts settings with every enum set, a default entry in each per-ecosystem
// map, and only configured ecosystems and repositories. max_data_age may also name an ecosystem
// that Defaults gives an age, so the settings that GET shows can be PUT back as they are.
func (s *Service) checkSettings(st core.Settings) error {
	ecosystems := slices.Collect(maps.Values(s.cfg.Repos))
	knownEco := func(e core.Ecosystem) bool { return e == "" || slices.Contains(ecosystems, e) }
	for _, c := range st.HardBlockClasses {
		if !valid(classNames, c) {
			return invalid("hard_block_classes entries must be one of %s", oneOf(classNames))
		}
	}
	if _, ok := st.Thresholds[""]; !ok {
		return invalid(`thresholds needs a default entry under the key ""`)
	}
	for e, t := range st.Thresholds {
		if !knownEco(e) {
			return invalid("thresholds: ecosystem %q has no configured repository", e)
		}
		for _, sev := range []core.Severity{t.BlockAt, t.WarnAt, t.UnratedAs} {
			if sev != 0 && (sev < core.SeverityLow || sev > core.SeverityCritical) {
				return invalid("thresholds: block_at, warn_at and unrated_as must be unset or one of low, medium, high, critical")
			}
		}
	}
	p, all := st.Precedence, []core.Criterion{core.MoreSpecificTarget, core.NarrowerScope, core.BlockOverAllow, core.NewerRule}
	if !slices.Equal(slices.Sorted(slices.Values(p[:])), all) {
		return invalid("precedence must list each of %s once", oneOf(criterionNames))
	}
	if _, ok := st.FailureMode[""]; !ok {
		return invalid(`failure_mode needs a default entry under the key ""`)
	}
	for e, m := range st.FailureMode {
		switch {
		case !knownEco(e):
			return invalid("failure_mode: ecosystem %q has no configured repository", e)
		case !valid(failureNames, m):
			return invalid("failure_mode values must be one of %s", oneOf(failureNames))
		}
	}
	if _, ok := st.MaxDataAge[""]; !ok {
		return invalid(`max_data_age needs a default entry under the key ""`)
	}
	builtIn := Defaults().MaxDataAge
	for e, age := range st.MaxDataAge {
		_, aged := builtIn[e]
		switch {
		case !knownEco(e) && !aged:
			return invalid("max_data_age: ecosystem %q has no configured repository and no default age", e)
		case age <= 0:
			return invalid("max_data_age values must be positive")
		}
	}
	for r := range st.ReportOnly {
		if _, ok := s.cfg.Repos[r]; !ok {
			return invalid("report_only: repository %q is not configured", r)
		}
	}
	return nil
}

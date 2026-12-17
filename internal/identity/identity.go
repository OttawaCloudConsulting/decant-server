// SPDX-License-Identifier: AGPL-3.0-or-later

// Package identity turns a presented credential into a Consumer, and owns accounts and their
// tokens. An account is a service account or a person, and one name is never both. A token is
// stored only as the SHA-256 hash of its secret.
package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"sync"
	"time"
	"uuid"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Identifier turns what the adapter extracted into a Consumer allowed to use repo, or an error.
// Trusted-proxy resolution of the source address happens here, nowhere else.
type Identifier interface {
	Identify(ctx context.Context, cred core.PresentedCredential, peer netip.AddrPort,
		forwarded []string, repo core.RepoID) (core.Consumer, error)
}

// Actor is who changes state through the management API, with the roles they hold. Source is the
// address of the client that sent the request, and every event that identity records for the
// actor carries it.
type Actor struct {
	ID     core.ActorID
	Roles  []Role
	Source netip.Addr
}

// AdminActor is the actor of the admin token, which the fifth slice removed. Audit rows from
// before then name it, so no account may take the name.
const AdminActor core.ActorID = "admin"

var (
	// ErrUnauthenticated means the credential is missing, unknown or revoked. gateway answers it
	// with a challenge.
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrForbidden means a valid credential that may not do what it asks, such as a token that
	// may not use the repository, or a person who may not set that password.
	ErrForbidden = errors.New("forbidden")

	// The errors below wrap a message that is safe to show the caller.
	ErrInvalid  = errors.New("invalid request")
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	// ErrUnavailable means a provider that decant cannot use yet, because it has not read the
	// provider's discovery document.
	ErrUnavailable = errors.New("unavailable")
)

// secretPrefix marks a decant token, so that people and secret scanners can recognize one.
const secretPrefix = "decant_"

// name is an RFC 1123 label. Account names become ConsumerIDs, URL path segments and rule scopes,
// and they never change.
var name = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// An account's kind, as identity_account stores it.
const (
	kindService = "service"
	kindUser    = "user"
)

var schema = store.Schema{Owner: "identity", Migrations: []string{`
CREATE TABLE identity_account (
	id         TEXT NOT NULL PRIMARY KEY, -- the account's name
	created_at INTEGER NOT NULL           -- Unix time in nanoseconds
) STRICT;
CREATE TABLE identity_token (
	id         TEXT NOT NULL PRIMARY KEY, -- UUIDv7
	account_id TEXT NOT NULL REFERENCES identity_account (id),
	hash       BLOB NOT NULL UNIQUE,      -- SHA-256 of the secret
	repos      TEXT NOT NULL,             -- JSON array of the repositories the token may use
	created_at INTEGER NOT NULL,
	revoked_at INTEGER                    -- NULL while the token is valid
) STRICT;
`, `
CREATE TABLE identity_anonymous (
	repo       TEXT NOT NULL PRIMARY KEY, -- a repository that admits anonymous consumers
	ranges     TEXT NOT NULL,             -- JSON array of the source prefixes it admits them from
	changed_at INTEGER NOT NULL           -- Unix time in nanoseconds
) STRICT;
`, `
ALTER TABLE identity_account ADD COLUMN kind TEXT NOT NULL DEFAULT 'service' CHECK (kind IN ('service', 'user'));
ALTER TABLE identity_account ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE identity_account ADD COLUMN disabled_at INTEGER;                     -- NULL while enabled
ALTER TABLE identity_account ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''; -- empty: no password
ALTER TABLE identity_account ADD COLUMN break_glass INTEGER NOT NULL DEFAULT 0;
-- The roles an administrator granted to a person.
CREATE TABLE identity_role (
	account_id TEXT NOT NULL REFERENCES identity_account (id),
	role       TEXT NOT NULL,
	PRIMARY KEY (account_id, role)
) STRICT, WITHOUT ROWID;
-- A person from an OIDC provider, keyed by the issuer and sub of their ID token, never by email,
-- with what the provider said at their last sign-in.
CREATE TABLE identity_provider_link (
	issuer       TEXT NOT NULL,
	subject      TEXT NOT NULL,
	account_id   TEXT NOT NULL UNIQUE REFERENCES identity_account (id),
	signed_in_at INTEGER NOT NULL, -- Unix time in nanoseconds
	groups       TEXT NOT NULL,    -- JSON array of "<provider>:<value>" groups
	claim_roles  TEXT NOT NULL,    -- JSON array of the roles that the claims map to
	PRIMARY KEY (issuer, subject)
) STRICT;
`, `
-- A person's failed sign-ins, in the window that opened at failures_since, and their lock.
ALTER TABLE identity_account ADD COLUMN sign_in_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE identity_account ADD COLUMN failures_since INTEGER NOT NULL DEFAULT 0; -- Unix time in nanoseconds
ALTER TABLE identity_account ADD COLUMN locked_until INTEGER NOT NULL DEFAULT 0;   -- 0: never locked
-- Failed sign-ins per client address, in the window that opened at since.
CREATE TABLE identity_sign_in_source (
	source   TEXT NOT NULL PRIMARY KEY, -- the client's address, '' when it is unresolved
	failures INTEGER NOT NULL,
	since    INTEGER NOT NULL           -- Unix time in nanoseconds
) STRICT;
CREATE INDEX identity_sign_in_source_since ON identity_sign_in_source (since);
-- A signed-in person's session, keyed by the SHA-256 of the secret in its cookie.
CREATE TABLE identity_session (
	hash       BLOB NOT NULL PRIMARY KEY,
	account_id TEXT NOT NULL REFERENCES identity_account (id),
	created_at INTEGER NOT NULL, -- Unix time in nanoseconds
	seen_at    INTEGER NOT NULL  -- the last request that moved it
) STRICT;
`, `
-- What a token is for, and when it stops working. Every earlier token is a service token, which
-- pulls packages and never expires.
ALTER TABLE identity_token ADD COLUMN purpose TEXT NOT NULL DEFAULT 'pull' CHECK (purpose IN ('pull', 'api'));
ALTER TABLE identity_token ADD COLUMN expires_at INTEGER; -- Unix time in nanoseconds; NULL: never
`, `
-- One row once bootstrap has created the first Admin. decant reopen-bootstrap deletes it.
CREATE TABLE identity_bootstrap (
	id      INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
	done_at INTEGER NOT NULL -- Unix time in nanoseconds
) STRICT;
-- The local sign-in switch. With no row, every local person may sign in.
CREATE TABLE identity_local_sign_in (
	id         INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
	mode       TEXT NOT NULL CHECK (mode IN ('all', 'break_glass_only')),
	changed_at INTEGER NOT NULL -- Unix time in nanoseconds
) STRICT;
-- A break-glass person is never locked. For one, sign_in_failures counts the failures in a row,
-- and failures_since is the last of them.
`, `
-- A provider sign-in that a browser started and has not finished, keyed by its state.
CREATE TABLE identity_sign_in_state (
	state        TEXT NOT NULL PRIMARY KEY,
	provider     TEXT NOT NULL,    -- the provider's id
	nonce        TEXT NOT NULL,
	verifier     TEXT NOT NULL,    -- the PKCE code verifier
	browser_hash BLOB NOT NULL,    -- SHA-256 of the secret in the browser's __Host-decant_signin cookie
	expires_at   INTEGER NOT NULL  -- Unix time in nanoseconds
) STRICT;
CREATE INDEX identity_sign_in_state_expires_at ON identity_sign_in_state (expires_at);
`, `
-- The key that seals each provider sign-in's state into its browser's __Host-decant_signin
-- cookie, which replaces identity_sign_in_state, so starting a sign-in writes nothing.
CREATE TABLE identity_sign_in_key (
	id         INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
	key        BLOB NOT NULL,   -- 32 bytes for AES-256-GCM
	created_at INTEGER NOT NULL -- Unix time in nanoseconds
) STRICT;
DROP INDEX identity_sign_in_state_expires_at;
DROP TABLE identity_sign_in_state;
`, `
-- Names identify people in audit history, rules and exceptions. Never reassign one.
CREATE TABLE identity_retired_name (
	id TEXT NOT NULL PRIMARY KEY
) STRICT;
`}}

type Config struct {
	// BootstrapToken is the secret that Bootstrap takes until bootstrap is done. Shorter than
	// MinBootstrapToken, Bootstrap takes no token.
	BootstrapToken string
	// Repos are the configured repositories, the only ones a token may be granted.
	Repos []core.RepoID
	// TrustedProxies are the prefixes of the reverse proxies whose X-Forwarded-For entries name
	// a request's source.
	TrustedProxies []netip.Prefix
	// Now is the clock of sign-ins and sessions. Nil means time.Now.
	Now func() time.Time
	// PublicURL is where people's browsers reach the management API. A provider sign-in returns
	// to <PublicURL>/api/v1/auth/<id>/callback, and then to PublicURL.
	PublicURL string
	// Providers are the OIDC providers that people sign in through, which cmd/decant checks.
	Providers []ProviderConfig
}

type Service struct {
	db  *store.DB
	rec audit.Recorder
	// bootstrap is the SHA-256 of the bootstrap token, or nil when it is too short.
	bootstrap *[sha256.Size]byte
	repos     []core.RepoID
	trusted   []netip.Prefix
	now       func() time.Time
	// sleep waits for d, or until ctx ends. Tests replace it with one that moves their clock.
	sleep  func(ctx context.Context, d time.Duration) error
	hasher hasher
	// dummy is the hash that a name with no password is checked against.
	dummy string
	// slots holds one token per password hash that runs.
	slots chan struct{}
	// waitMu guards the per-source sign-in and break-glass backoff counts.
	waitMu  sync.Mutex
	waiting map[waiter]int
	// providers are the OIDC providers by id, and byIssuer the same by issuer.
	providers map[string]*provider
	byIssuer  map[string]*provider
	publicURL string
	// sealer seals each provider sign-in's state into its cookie, under the sign-in key.
	sealer cipher.AEAD
}

var _ Identifier = (*Service)(nil)

type Account struct {
	Name      core.ConsumerID
	CreatedAt time.Time
}

type Token struct {
	ID        core.CredentialID
	Account   core.ConsumerID
	Purpose   Purpose
	Repos     []core.RepoID
	CreatedAt time.Time
	// ExpiresAt is zero for a token that never expires, which only a service token is.
	ExpiresAt time.Time
	// RevokedAt is zero while the token is not revoked.
	RevokedAt time.Time
}

// New applies the identity schema to db. rec records every token change inside the
// transaction that makes it.
func New(ctx context.Context, db *store.DB, rec audit.Recorder, cfg Config) (*Service, error) {
	if err := db.Migrate(ctx, schema); err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	sealer, err := signInSealer(ctx, db, now())
	if err != nil {
		return nil, err
	}
	s := &Service{db: db, rec: rec, repos: slices.Clone(cfg.Repos), trusted: slices.Clone(cfg.TrustedProxies), now: now,
		sleep: sleep, hasher: passwordHasher, dummy: dummyHash(), slots: make(chan struct{}, runtime.GOMAXPROCS(0)),
		waiting: map[waiter]int{}, providers: map[string]*provider{}, byIssuer: map[string]*provider{}, publicURL: cfg.PublicURL, sealer: sealer}
	if len(cfg.BootstrapToken) >= MinBootstrapToken {
		hash := sha256.Sum256([]byte(cfg.BootstrapToken))
		s.bootstrap = &hash
	}
	for _, pc := range cfg.Providers {
		p := newProvider(pc, cfg.PublicURL)
		s.providers[pc.ID], s.byIssuer[pc.Issuer] = p, p
	}
	providerUnavailable.Add(int64(len(cfg.Providers)))
	return s, nil
}

// signInSealer returns the AEAD that seals each provider sign-in's state, under the key in
// identity_sign_in_key. When the table has no row, it creates the key first, with an insert that
// does nothing on conflict, and reads the row that won, so two processes that start at once keep
// one key and no sign-in ever writes it.
func signInSealer(ctx context.Context, db *store.DB, now time.Time) (cipher.AEAD, error) {
	var key []byte
	read := func(tx store.Tx) error {
		err := tx.QueryRow(`SELECT key FROM identity_sign_in_key`).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	err := db.Read(ctx, read)
	if err == nil && key == nil {
		fresh := make([]byte, 32)
		rand.Read(fresh)
		err = db.Write(ctx, func(tx store.Tx) error {
			if _, err := tx.Exec(`INSERT INTO identity_sign_in_key (id, key, created_at) VALUES (1, ?, ?) ON CONFLICT (id) DO NOTHING`,
				fresh, now.UnixNano()); err != nil {
				return err
			}
			return read(tx)
		})
	}
	if err != nil {
		return nil, fmt.Errorf("identity: sign-in key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("identity: sign-in key: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// sleep waits for d, or until ctx ends and then returns its error.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ClientAddr returns the address of the client that sent a management request, resolved as
// Identify resolves a package request's source. It is the zero Addr when it cannot be resolved.
func (s *Service) ClientAddr(peer netip.AddrPort, forwarded []string) netip.Addr {
	source, _ := resolveSource(s.trusted, peer.Addr(), forwarded)
	return source
}

// Identify decides who a request is. A request that sends no credential, Scheme "none", may be
// the anonymous consumer, as anonymous decides. A request that sends one is decided by it, even
// on a repository that admits anonymous consumers: a pull token, presented under bearer or
// basic, that is valid and granted repo. A service account's token gives a service consumer,
// and a person's gives a user consumer with the groups stored at their last provider sign-in.
// Any other credential, such as a wrong, revoked, expired or unreadable one, an api token, a token
// of a disabled person, or one of a person whose provider sign-in is stale, is refused with
// ErrUnauthenticated and never made anonymous, so the gateway answers it with a challenge. A
// token of an account named core.AnonymousID is refused as unknown, so no consumer but the
// anonymous one has that ID. The consumer's source is the client address that resolveSource
// finds behind the trusted proxies. When it finds none, the source is the zero Addr and a token
// still identifies the request.
func (s *Service) Identify(ctx context.Context, cred core.PresentedCredential, peer netip.AddrPort,
	forwarded []string, repo core.RepoID) (core.Consumer, error) {
	source, ignored := resolveSource(s.trusted, peer.Addr(), forwarded)
	if ignored {
		forwardedIgnored.Add(1)
	}
	if !source.IsValid() {
		sourceUnresolved.Add(1)
	}
	if cred == (core.PresentedCredential{Scheme: "none"}) {
		return s.anonymous(ctx, repo, source, ignored)
	}
	if (cred.Scheme != "bearer" && cred.Scheme != "basic") || cred.Secret == "" {
		return core.Consumer{}, ErrUnauthenticated
	}
	hash := sha256.Sum256([]byte(cred.Secret))
	now := s.now()
	var id, account, kind, repos string
	var groups, issuer sql.NullString
	var signedIn int64
	err := s.db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT t.id, t.account_id, a.kind, t.repos, l.groups, l.issuer, coalesce(l.signed_in_at, 0) FROM identity_token t
			JOIN identity_account a ON a.id = t.account_id LEFT JOIN identity_provider_link l ON l.account_id = a.id
			WHERE t.hash = ? AND t.revoked_at IS NULL AND t.purpose = ? AND a.disabled_at IS NULL AND a.id <> ?
				AND (t.expires_at > ? OR (t.expires_at IS NULL AND a.kind = ?))`,
			hash[:], string(PurposePull), string(core.AnonymousID), now.UnixNano(), kindService).Scan(&id, &account, &kind, &repos, &groups, &issuer, &signedIn)
	})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !s.fresh(issuer, signedIn, now)) {
		return core.Consumer{}, ErrUnauthenticated
	}
	if err != nil {
		return core.Consumer{}, fmt.Errorf("identity: identify: %w", err)
	}
	var granted []core.RepoID
	if err := json.Unmarshal([]byte(repos), &granted); err != nil {
		return core.Consumer{}, fmt.Errorf("identity: token %s: %w", id, err)
	}
	if !slices.Contains(granted, repo) {
		return core.Consumer{}, ErrForbidden
	}
	c, err := consumer(core.ConsumerID(account), kind, groups)
	if err != nil {
		return core.Consumer{}, err
	}
	c.Credential, c.Source = core.CredentialID(id), source
	return c, nil
}

// Consumer returns the consumer that account is when it pulls packages, for explain:
// core.AnonymousID is the anonymous consumer, a service account is a service consumer, and a
// person is a user consumer with the groups stored at their last provider sign-in. An account
// that does not exist gives ErrNotFound. The consumer names no credential and no source.
func (s *Service) Consumer(ctx context.Context, account core.ConsumerID) (core.Consumer, error) {
	if account == core.AnonymousID {
		return core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous}, nil
	}
	var kind string
	var groups sql.NullString
	err := s.db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT a.kind, l.groups FROM identity_account a LEFT JOIN identity_provider_link l ON l.account_id = a.id
			WHERE a.id = ?`, string(account)).Scan(&kind, &groups)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return core.Consumer{}, fmt.Errorf("account %q %w", account, ErrNotFound)
	}
	if err != nil {
		return core.Consumer{}, fmt.Errorf("identity: consumer: %w", err)
	}
	return consumer(account, kind, groups)
}

// consumer returns the consumer that account of kind is, with groups, the groups stored at a
// person's last provider sign-in, or NULL when it has none.
func consumer(account core.ConsumerID, kind string, groups sql.NullString) (core.Consumer, error) {
	c := core.Consumer{ID: account, Kind: core.ConsumerService}
	if kind == kindUser {
		c.Kind = core.ConsumerUser
	}
	if groups.Valid {
		if err := json.Unmarshal([]byte(groups.String), &c.Groups); err != nil {
			return core.Consumer{}, fmt.Errorf("identity: groups of %s: %w", account, err)
		}
	}
	return c, nil
}

// CreateAccount creates a service account and records its creation in the same transaction.
func (s *Service) CreateAccount(ctx context.Context, by Actor, account core.ConsumerID) (Account, error) {
	at, err := s.createAccount(ctx, by, kindService, account, "", audit.ServiceAccountCreated)
	if err != nil {
		return Account{}, err
	}
	return Account{Name: account, CreatedAt: at}, nil
}

// createAccount creates an account of kind and records ev for it in the same transaction. A
// person and a service account share the name check and the namespace, so a name that either
// kind holds gives ErrExists.
func (s *Service) createAccount(ctx context.Context, by Actor, kind string, account core.ConsumerID, displayName string, ev audit.Kind) (time.Time, error) {
	if err := validName(account); err != nil {
		return time.Time{}, err
	}
	detail, err := json.Marshal(struct {
		Account core.ConsumerID `json:"account"`
	}{account})
	if err != nil {
		return time.Time{}, err
	}
	at := time.Now().UTC()
	err = s.db.Write(ctx, func(tx store.Tx) error {
		if err := insertAccount(tx, kind, account, displayName, "", at); err != nil {
			return err
		}
		return s.rec.RecordTx(tx, audit.Event{Kind: ev, Actor: by.ID, Source: by.Source, At: at, Detail: detail})
	})
	if err != nil {
		return time.Time{}, err
	}
	return at, nil
}

// validName returns ErrInvalid when account may not name a new account.
func validName(account core.ConsumerID) error {
	if !name.MatchString(string(account)) {
		return fmt.Errorf("%w: account name %q must be 1 to 63 lower-case letters, digits or hyphens, and start and end with a letter or digit", ErrInvalid, account)
	}
	switch account {
	case core.AnonymousID:
		return fmt.Errorf("%w: account name %q is reserved for the anonymous consumer", ErrInvalid, account)
	case core.ConsumerID(AdminActor):
		return fmt.Errorf("%w: account name %q is reserved for the administrator", ErrInvalid, account)
	}
	return nil
}

// insertAccount inserts the account of kind in tx, with passwordHash, which is empty for none. A
// name that either kind holds gives ErrExists.
func insertAccount(tx store.Tx, kind string, account core.ConsumerID, displayName, passwordHash string, at time.Time) error {
	var retired bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM identity_retired_name WHERE id = ?)`, string(account)).Scan(&retired); err != nil {
		return err
	}
	if retired {
		return fmt.Errorf("%w: the name %q belonged to a deleted user and cannot be reused", ErrExists, account)
	}
	res, err := tx.Exec(`INSERT INTO identity_account (id, kind, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (id) DO NOTHING`, string(account), kind, displayName, passwordHash, at.UnixNano())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var held string
		if err := tx.QueryRow(`SELECT kind FROM identity_account WHERE id = ?`, string(account)).Scan(&held); err != nil {
			return err
		}
		return fmt.Errorf("%s %q %w", kindNoun[held], account, ErrExists)
	}
	return nil
}

// kindNoun names each kind of account in messages.
var kindNoun = map[string]string{kindService: "service account", kindUser: "person"}

// tokenChange is the Detail of a TokenChanged event. It never holds the secret or its hash.
type tokenChange struct {
	Action       string            `json:"action"`
	Token        core.CredentialID `json:"token"`
	Account      core.ConsumerID   `json:"account"`
	Repositories []core.RepoID     `json:"repositories,omitempty"`
	// Purpose and ExpiresAt are set when a personal token is created.
	Purpose   Purpose   `json:"purpose,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// CreateToken issues a token for the service account account that may use repos, and returns it
// with its secret. The secret is not stored and cannot be read again. A person is not a service
// account, so a token for one gives ErrNotFound.
func (s *Service) CreateToken(ctx context.Context, by Actor, account core.ConsumerID, repos []core.RepoID) (Token, string, error) {
	repos, err := s.pullRepos(repos)
	if err != nil {
		return Token{}, "", err
	}
	reposJSON, err := json.Marshal(repos)
	if err != nil {
		return Token{}, "", err
	}
	secret := newSecret()
	hash := sha256.Sum256([]byte(secret))
	t := Token{ID: core.CredentialID(uuid.NewV7().String()), Account: account, Purpose: PurposePull, Repos: repos, CreatedAt: time.Now().UTC()}
	detail, err := json.Marshal(tokenChange{Action: "created", Token: t.ID, Account: account, Repositories: repos})
	if err != nil {
		return Token{}, "", err
	}
	err = s.db.Write(ctx, func(tx store.Tx) error {
		res, err := tx.Exec(`INSERT INTO identity_token (id, account_id, hash, repos, created_at)
			SELECT ?, id, ?, ?, ? FROM identity_account WHERE id = ? AND kind = ?`,
			string(t.ID), hash[:], string(reposJSON), t.CreatedAt.UnixNano(), string(account), kindService)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("service account %q %w", account, ErrNotFound)
		}
		return s.rec.RecordTx(tx, audit.Event{Kind: audit.TokenChanged, Actor: by.ID, Source: by.Source, At: t.CreatedAt, Detail: detail})
	})
	if err != nil {
		return Token{}, "", err
	}
	return t, secret, nil
}

// pullRepos returns the repositories that a pull token is granted, sorted and without
// duplicates, or ErrInvalid when there are none or one is not configured.
func (s *Service) pullRepos(repos []core.RepoID) ([]core.RepoID, error) {
	if len(repos) == 0 {
		return nil, fmt.Errorf("%w: a token needs at least one repository", ErrInvalid)
	}
	repos = slices.Clone(repos)
	slices.Sort(repos)
	repos = slices.Compact(repos)
	for _, r := range repos {
		if !slices.Contains(s.repos, r) {
			return nil, fmt.Errorf("%w: repository %q is not configured", ErrInvalid, r)
		}
	}
	return repos, nil
}

// RevokeToken revokes a token. A caller with PermAdminister revokes any token, and anyone else
// only a token of their own account: another account's token gives ErrNotFound, as an unknown
// one does. Revoking a revoked token changes nothing and records nothing.
func (s *Service) RevokeToken(ctx context.Context, by Actor, id core.CredentialID) error {
	return s.db.Write(ctx, func(tx store.Tx) error {
		var account string
		var revoked sql.NullInt64
		err := tx.QueryRow(`SELECT account_id, revoked_at FROM identity_token WHERE id = ?`, string(id)).Scan(&account, &revoked)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !by.Can(PermAdminister) && account != string(by.ID)) {
			return fmt.Errorf("token %q %w", id, ErrNotFound)
		}
		if err != nil || revoked.Valid {
			return err
		}
		now := time.Now().UTC()
		if _, err := tx.Exec(`UPDATE identity_token SET revoked_at = ? WHERE id = ?`, now.UnixNano(), string(id)); err != nil {
			return err
		}
		detail, err := json.Marshal(tokenChange{Action: "revoked", Token: id, Account: core.ConsumerID(account)})
		if err != nil {
			return err
		}
		return s.rec.RecordTx(tx, audit.Event{Kind: audit.TokenChanged, Actor: by.ID, Source: by.Source, At: now, Detail: detail})
	})
}

// newSecret returns a random secret after the decant prefix.
func newSecret() string { return secretPrefix + randomSecret() }

// randomSecret returns 32 random bytes in URL-safe base64.
func randomSecret() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

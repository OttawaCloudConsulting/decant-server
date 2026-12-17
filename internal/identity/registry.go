// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// RegistryTokenTTL bounds the lifetime of a registry bearer. Its underlying pull
// credential can stop working sooner.
const RegistryTokenTTL = 5 * time.Minute

// Registry exchanges pull credentials for short-lived registry bearers. Sealing
// the credential lets Identify check it on every request without a session table
// or a second implementation of the account and repository checks.
type Registry struct {
	ids    Identifier
	repos  []core.RepoID
	sealer cipher.AEAD
	now    func() time.Time
}

type registryGrant struct {
	Repo    core.RepoID
	Image   string // empty for a login, which grants only the registry ping
	Secret  string // empty for anonymous pulls
	Expires int64
}

// NewRegistry uses a fresh key per handler. After a restart clients must exchange
// their credentials again.
func NewRegistry(ids Identifier, repos []core.RepoID) *Registry {
	var key [32]byte
	rand.Read(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	sealer, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return &Registry{ids: ids, repos: slices.Clone(repos), sealer: sealer, now: time.Now}
}

// Serves reports whether repo is configured for registry traffic.
func (s *Registry) Serves(repo core.RepoID) bool {
	return repo != "" && slices.Contains(s.repos, repo)
}

// Exchange checks the requested image's repository. A login has no scope, so
// find one configured registry repository that the credential may use.
func (s *Registry) Exchange(ctx context.Context, cred core.PresentedCredential, peer netip.AddrPort,
	forwarded []string, repo core.RepoID, image string) (string, error) {
	if cred != (core.PresentedCredential{Scheme: "none"}) && (cred.Scheme != "basic" || cred.Secret == "") {
		return "", ErrUnauthenticated
	}
	repos := s.repos
	if repo != "" || image != "" {
		if image == "" || !s.Serves(repo) {
			return "", ErrForbidden
		}
		repos = []core.RepoID{repo}
	} else if cred.Scheme == "none" {
		return "", ErrUnauthenticated
	}
	for _, id := range repos {
		_, err := s.ids.Identify(ctx, cred, peer, forwarded, id)
		if errors.Is(err, ErrForbidden) {
			continue
		}
		if err != nil {
			return "", err
		}
		grant := registryGrant{id, image, cred.Secret, s.now().Add(RegistryTokenTTL).UnixNano()}
		plain, err := json.Marshal(grant)
		if err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(s.sealer.Seal(nil, nil, plain, nil)), nil
	}
	return "", ErrForbidden
}

// Identify accepts a bearer for exactly the requested image or for a ping
// (both repo and image empty), and returns the pull credential it carries.
// Resolve the source of this request, even when the client exchanged the
// credential from a different address.
func (s *Registry) Identify(ctx context.Context, bearer string, peer netip.AddrPort,
	forwarded []string, repo core.RepoID, image string) (core.Consumer, core.PresentedCredential, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(bearer)
	if err != nil {
		return core.Consumer{}, core.PresentedCredential{}, ErrUnauthenticated
	}
	plain, err := s.sealer.Open(nil, nil, sealed, nil)
	var grant registryGrant
	if err != nil || json.Unmarshal(plain, &grant) != nil || s.now().UnixNano() >= grant.Expires {
		return core.Consumer{}, core.PresentedCredential{}, ErrUnauthenticated
	}
	if repo != "" || image != "" {
		if image == "" || grant.Repo != repo || grant.Image != image {
			return core.Consumer{}, core.PresentedCredential{}, ErrUnauthenticated
		}
	}
	cred := core.PresentedCredential{Scheme: "none"}
	if grant.Secret != "" {
		cred = core.PresentedCredential{Scheme: "basic", Secret: grant.Secret}
	}
	c, err := s.ids.Identify(ctx, cred, peer, forwarded, grant.Repo)
	return c, cred, err
}

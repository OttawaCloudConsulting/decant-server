// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
)

// RegistryAuth handles the registry ping and token exchange. The manifest and
// blob handlers call Identify with the image name, without its tag or digest.
type RegistryAuth struct {
	registry  *identity.Registry
	service   string
	challenge string
}

// NewRegistryAuth builds the challenge from the configured gateway URL. A
// request's Host must never choose where the client sends its pull credential.
func NewRegistryAuth(ids identity.Identifier, baseURL string, repos []core.RepoID) *RegistryAuth {
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") ||
		base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return &RegistryAuth{}
	}
	realm := strings.TrimRight(base.String(), "/") + "/v2/token"
	return &RegistryAuth{
		registry:  identity.NewRegistry(ids, repos),
		service:   base.Host,
		challenge: fmt.Sprintf(`Bearer realm=%q,service=%q`, realm, base.Host),
	}
}

func (a *RegistryAuth) ready(w http.ResponseWriter) bool {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	if a.registry == nil {
		registryError(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return false
	}
	return true
}

func (a *RegistryAuth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.ready(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.EscapedPath() {
	case "/v2/":
		if _, _, ok := a.authorize(w, r, "", ""); ok {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("{}"))
		}
	case "/v2/token":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			registryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED")
			return
		}
		a.exchange(w, r)
	default:
		http.NotFound(w, r)
	}
}

// The OCI distribution name grammar excludes tags, digests and action lists.
var registryImage = regexp.MustCompile(`^[a-z0-9]+(([._]|__|-+|/)[a-z0-9]+)*$`)

func (a *RegistryAuth) exchange(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["scope"]) > 1 || len(q["service"]) > 1 ||
		(q.Has("service") && q.Get("service") != a.service) {
		registryError(w, http.StatusBadRequest, "DENIED")
		return
	}
	var repo, image string
	if scope := q.Get("scope"); scope != "" {
		name, pull := strings.CutSuffix(scope, ":pull")
		name, repository := strings.CutPrefix(name, "repository:")
		repo, image, _ = strings.Cut(name, "/")
		if !repository || !pull || repo == "" || !registryImage.MatchString(image) {
			registryError(w, http.StatusForbidden, "DENIED")
			return
		}
	}
	cred := core.PresentedCredential{Scheme: "none"}
	if values := r.Header.Values("Authorization"); len(values) > 0 {
		_, secret, ok := r.BasicAuth()
		if len(values) != 1 || !ok || secret == "" {
			a.failure(w, "", "", identity.ErrUnauthenticated)
			return
		}
		cred = core.PresentedCredential{Scheme: "basic", Secret: secret}
	}
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	token, err := a.registry.Exchange(r.Context(), cred, peer, r.Header.Values("X-Forwarded-For"), core.RepoID(repo), image)
	if err != nil {
		a.failure(w, "", "", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expires_in"`
	}{token, int(identity.RegistryTokenTTL / time.Second)})
}

// Identify returns the consumer for a read of repo/image, and the pull credential
// that its bearer carries. On failure it writes the response, including the
// scoped challenge when a new bearer is needed.
func (a *RegistryAuth) Identify(w http.ResponseWriter, r *http.Request, repo core.RepoID, image string) (core.Consumer, core.PresentedCredential, bool) {
	if !a.ready(w) {
		return core.Consumer{}, core.PresentedCredential{}, false
	}
	if !a.registry.Serves(repo) || !registryImage.MatchString(image) {
		registryError(w, http.StatusBadRequest, "NAME_INVALID")
		return core.Consumer{}, core.PresentedCredential{}, false
	}
	return a.authorize(w, r, repo, image)
}

func (a *RegistryAuth) authorize(w http.ResponseWriter, r *http.Request, repo core.RepoID, image string) (core.Consumer, core.PresentedCredential, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		registryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED")
		return core.Consumer{}, core.PresentedCredential{}, false
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if len(r.Header.Values("Authorization")) != 1 || !strings.EqualFold(scheme, "Bearer") || token == "" {
		a.failure(w, repo, image, identity.ErrUnauthenticated)
		return core.Consumer{}, core.PresentedCredential{}, false
	}
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	c, cred, err := a.registry.Identify(r.Context(), token, peer, r.Header.Values("X-Forwarded-For"), repo, image)
	if err != nil {
		a.failure(w, repo, image, err)
		return core.Consumer{}, core.PresentedCredential{}, false
	}
	return c, cred, true
}

func (a *RegistryAuth) failure(w http.ResponseWriter, repo core.RepoID, image string, err error) {
	switch {
	case errors.Is(err, identity.ErrUnauthenticated):
		challenge := a.challenge
		if image != "" {
			challenge += fmt.Sprintf(`,scope="repository:%s/%s:pull"`, repo, image)
		}
		w.Header().Set("WWW-Authenticate", challenge)
		registryError(w, http.StatusUnauthorized, "UNAUTHORIZED")
	case errors.Is(err, identity.ErrForbidden):
		registryError(w, http.StatusForbidden, "DENIED")
	default:
		registryError(w, http.StatusServiceUnavailable, "UNAVAILABLE")
	}
}

func registryError(w http.ResponseWriter, status int, code string) {
	registryErrorMessage(w, status, code, http.StatusText(status))
}

func registryErrorMessage(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"code": code, "message": message}}})
}

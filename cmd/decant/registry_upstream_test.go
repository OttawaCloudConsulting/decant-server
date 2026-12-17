// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestRegistryTransport(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if r.Header.Get("Cookie") != "" || auth == "Bearer decant-secret" {
			t.Error("forwarded credentials to registry")
		}
		switch r.URL.Path {
		case "/token":
			if auth != "" || r.URL.Query().Get("service") != "local" {
				t.Error("unexpected token request")
			}
			fmt.Fprintf(w, `{"access_token":%q}`, r.URL.Query().Get("scope"))
		case "/mirror/v2/public/manifests/v1":
			io.WriteString(w, "public")
		default:
			if r.Header.Get("If-None-Match") != `"version"` {
				t.Error("lost cache validator")
			}
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/mirror/v2/"), "/manifests/v1")
			scope := "repository:" + name + ":pull"
			if auth == "" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="http://%s/token", service="local",scope="%s"`, r.Host, scope))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if auth != "Bearer "+scope {
				t.Errorf("wrong credentials for %s", name)
			}
			io.WriteString(w, name)
		}
	}))
	t.Cleanup(up.Close)
	root, _ := url.Parse(up.URL + "/mirror")
	client := &http.Client{Transport: registryTransport(up.Client().Transport, []*url.URL{root})}
	for _, name := range []string{"public", "org/one", "org/manifests/sub/image", "org/two"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			req, _ := http.NewRequest(http.MethodGet, up.URL+"/mirror/v2/"+name+"/manifests/v1", nil)
			req.Header.Set("If-None-Match", `"version"`)
			req.Header.Set("Authorization", "Bearer decant-secret")
			req.Header.Set("Cookie", "session=private")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			if err != nil || string(data) != name || req.Header.Get("Authorization") != "Bearer decant-secret" {
				t.Fatalf("got %d %q, %v", resp.StatusCode, data, err)
			}
		})
	}
}

type registryRoundTrip func(*http.Request) *http.Response

func (f registryRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req), nil }

func TestRegistryRedirectTargets(t *testing.T) {
	root, _ := url.Parse("https://registry-1.docker.io")
	for _, tt := range []struct {
		target  string
		allowed bool
	}{
		{"https://production.cloudfront.docker.com/data?signature=value", true},
		{"http://production.cloudfront.docker.com/data", false},
		{"https://production.cloudfront.docker.com.example.org/data", false},
		{"https://name@production.cloudfront.docker.com/data", false},
		{"https://production.cloudfront.docker.com:8080/data", false},
	} {
		t.Run(tt.target, func(t *testing.T) {
			seen := false
			f := registryRoundTrip(func(req *http.Request) *http.Response {
				h := make(http.Header)
				status := 200
				switch req.URL.Host {
				case "registry-1.docker.io":
					if req.Header.Get("Authorization") == "" {
						status = 401
						h.Set("WWW-Authenticate", `Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:team/pkg:pull"`)
					} else {
						status = 307
						h.Set("Location", tt.target)
					}
				case "auth.docker.io":
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"token":"hub-token"}`))}
				default:
					seen = true
					if req.URL.String() != tt.target || req.Header.Get("Authorization") != "" || req.Host != req.URL.Host {
						t.Fatal("bad redirect request")
					}
				}
				return &http.Response{StatusCode: status, Header: h, Body: http.NoBody}
			})
			req, _ := http.NewRequest(http.MethodGet, root.String()+"/v2/team/pkg/blobs/sha256:a", nil)
			resp, err := registryTransport(f, []*url.URL{root}).RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if seen != tt.allowed || (resp.StatusCode == 200) != tt.allowed {
				t.Errorf("followed=%v, status=%d", seen, resp.StatusCode)
			}
		})
	}
}

func TestRegistryRejectsUntrustedChallenges(t *testing.T) {
	root, _ := url.Parse("https://example.com")
	for _, c := range []string{
		`Bearer realm="https://other.example.org/token",scope="repository:a:pull"`,
		`Bearer realm="http://example.com/token",scope="repository:a:pull"`,
		`Bearer realm="https://example.com/token",scope="repository:b:pull"`,
		`Bearer realm="https://example.com/token",scope="repository:a:pull,push"`,
		`Bearer realm="https://example.com/token",realm="https://other.example.org/token",scope="repository:a:pull"`,
		`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a:pull"`,
	} {
		if _, ok := tokenEndpoint(root, c, "a", false); ok {
			t.Errorf("accepted %q", c)
		}
	}
}

func TestRegistryLeavesOtherRequestsAlone(t *testing.T) {
	root, _ := url.Parse("https://example.org")
	for _, path := range []string{"https://example.org/npm/thing", "https://elsewhere.example.org/v2/a/manifests/v1"} {
		req, _ := http.NewRequest(http.MethodGet, path, nil)
		f := registryRoundTrip(func(r *http.Request) *http.Response {
			if req != r {
				t.Fatal("rewrote unrelated request")
			}
			return &http.Response{StatusCode: 401, Body: http.NoBody}
		})
		resp, err := registryTransport(f, []*url.URL{root}).RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
}

func TestRegistryDockerHubLive(t *testing.T) {
	if os.Getenv("DECANT_DOCKER_HUB_LIVE") == "" {
		t.Skip("set DECANT_DOCKER_HUB_LIVE to fetch the hello-world layer")
	}
	root, _ := url.Parse("https://registry-1.docker.io")
	const digest = "sha256:4f55086f7dd096d48b0e49be066971a8ed996521c2e190aa21b2435a847198b4"
	client := upstreamClient()
	client.Transport = registryTransport(client.Transport, []*url.URL{root})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(root.String() + "/v2/library/hello-world/blobs/" + digest)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	if err != nil || resp.StatusCode != 200 || fmt.Sprintf("sha256:%x", h.Sum(nil)) != digest {
		t.Fatalf("status %d, %d bytes, %v", resp.StatusCode, n, err)
	}
	t.Logf("verified %d bytes", n)
}

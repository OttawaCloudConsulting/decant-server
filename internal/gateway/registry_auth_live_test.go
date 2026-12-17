// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package gateway_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
)

// TestLiveRegistryLogin uses an isolated Docker config and a loopback registry.
func TestLiveRegistryLogin(t *testing.T) {
	f := newFixture(t)
	tok, secret, err := f.ids.CreateToken(t.Context(), administrator, "ci-a", []core.RepoID{repo})
	if err != nil {
		t.Fatal(err)
	}
	const config = `{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]}}`
	configDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(config)))
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[]}`, configDigest, len(config))
	seen := make(chan core.Consumer, 1)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	auth := gateway.NewRegistryAuth(f.ids, srv.URL, []core.RepoID{repo})
	mux.Handle("/v2/", auth)
	mux.HandleFunc("/v2/"+string(repo)+"/team/app/manifests/latest", func(w http.ResponseWriter, r *http.Request) {
		c, _, ok := auth.Identify(w, r, repo, "team/app")
		if !ok {
			return
		}
		select {
		case seen <- c:
		default:
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		w.Header().Set("Docker-Content-Digest", fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifest))))
		w.Write([]byte(manifest))
	})
	mux.HandleFunc("/v2/"+string(repo)+"/team/app/blobs/"+configDigest, func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := auth.Identify(w, r, repo, "team/app"); ok {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Docker-Content-Digest", configDigest)
			w.Write([]byte(config))
		}
	})
	host := strings.TrimPrefix(srv.URL, "http://")
	dir := t.TempDir()
	docker := func(input string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", append([]string{"--config", dir}, args...)...)
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH")}
		cmd.Stdin = strings.NewReader(input)
		return cmd.CombinedOutput()
	}
	if out, err := docker(secret, "login", "--username", "ci-a", "--password-stdin", host); err != nil {
		t.Fatalf("docker login: %v: %s", err, out)
	}
	inspect := []string{"manifest", "inspect", "--insecure", host + "/" + string(repo) + "/team/app:latest"}
	if out, err := docker("", inspect...); err != nil {
		t.Fatalf("docker manifest inspect: %v: %s", err, out)
	}
	select {
	case c := <-seen:
		if c.ID != tok.Account || c.Credential != tok.ID || c.Kind != core.ConsumerService {
			t.Fatalf("manifest consumer = %+v, want ci-a using %s", c, tok.ID)
		}
	default:
		t.Fatal("no authenticated manifest request")
	}
	if err := f.ids.RevokeToken(t.Context(), administrator, tok.ID); err != nil {
		t.Fatal(err)
	}
	if out, err := docker("", inspect...); err == nil || !strings.Contains(strings.ToLower(string(out)), "unauthorized") {
		t.Fatalf("inspect after revocation: %v: %s, want unauthorized", err, out)
	}
}

// TestLiveRegistryLoginCost compares loopback HTTP exchanges without CLI startup.
// The direct fixture checks a fixed Basic password. The package request reads
// warm metadata through the existing gateway.
func TestLiveRegistryLoginCost(t *testing.T) {
	f := newFixture(t)
	secret := f.tokens["ci-a"]
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("ci-a:"+secret))
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.Handle("/v2/", gateway.NewRegistryAuth(f.ids, srv.URL, []core.RepoID{repo}))
	mux.HandleFunc("/direct/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte("{}"))
	})
	reg := &fixture{t: t, srv: srv}
	measure := func(label string, run func()) {
		t.Helper()
		run()
		const n = 100
		times := make([]time.Duration, n)
		before := counters(t).reads
		for i := range n {
			start := time.Now()
			run()
			times[i] = time.Since(start)
		}
		reads := counters(t).reads - before
		slices.Sort(times)
		t.Logf("%s: median %v, p95 %v, %.2f store reads/op", label, times[n/2], times[95*n/100], float64(reads)/n)
	}
	measure("direct Basic login", func() {
		if reg.get("/direct/", "").status != 401 || reg.get("/direct/", "", "Authorization", basic).status != 200 {
			t.Fatal("direct login failed")
		}
	})
	measure("authenticated package", func() {
		if f.get("/npm-public/is-number", secret).status != 200 {
			t.Fatal("package request failed")
		}
	})
	measure("registry login", func() {
		if reg.get("/v2/", "").status != 401 {
			t.Fatal("missing registry challenge")
		}
		resp := reg.get("/v2/token?service="+srv.Listener.Addr().String(), "", "Authorization", basic)
		var grant struct{ Token string }
		if resp.status != 200 || json.Unmarshal(resp.body, &grant) != nil || reg.get("/v2/", grant.Token).status != 200 {
			t.Fatal("registry login failed")
		}
	})
}

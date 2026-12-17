// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// Keep advisories unavailable so the desktop's default fail-open policy applies.
func TestDesktopPullRefusals(t *testing.T) {
	const allowed = "1.0.0-rc.-1"
	const tarball = "verified tarball"
	blocked := []string{"1.0.0-alpha.-1", "1.0.0-9223372036854775808"}
	tarPath := func(v string) string { return "/pad/-/pad-" + v + ".tgz" }
	sum := sha512.Sum512([]byte(tarball))
	var versions []string
	for _, v := range append(blocked, allowed, "2.0.0", "3.0.0") {
		versions = append(versions, fmt.Sprintf(`%q:{"name":"pad","version":%q,"dist":{"tarball":"https://registry.npmjs.org%s","integrity":"sha512-%s"}}`,
			v, v, tarPath(v), base64.StdEncoding.EncodeToString(sum[:])))
	}
	const image = "/v2/images/team/app/"
	digest := "sha256:" + strings.Repeat("a", 64)
	var served atomic.Int32
	cfg := desktopTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pad":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"pad","dist-tags":{"latest":"3.0.0"},"versions":{%s}}`, strings.Join(versions, ","))
		case tarPath(allowed), tarPath(blocked[0]), tarPath(blocked[1]):
			served.Add(1)
			io.WriteString(w, tarball)
		case tarPath("2.0.0"), tarPath("3.0.0"):
			// A short response at exactly 4 GiB is an interrupted fill, not a size refusal.
			size := int64(4 << 30)
			if r.URL.Path == tarPath("3.0.0") {
				size++
			}
			w.Header().Set("Content-Length", fmt.Sprint(size))
			io.WriteString(w, "partial")
		case "/v2/team/app/manifests/latest":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			fmt.Fprintf(w, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
				"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":100},
				"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":%q,"size":4294967297}]}`,
				strings.Repeat("b", 64), digest)
		default:
			http.NotFound(w, r)
		}
	})
	err := run(t.Context(), cfg, "", func(site http.Handler) error {
		get := func(path, token string, status int) (string, string) {
			t.Helper()
			if token != "" {
				token = "Bearer " + token
			}
			return desktopGet(t, cfg, path, cfg.Listen.Gateway, token, status)
		}
		refused := func(path, token string, status int, reason string, effect core.Effect) string {
			t.Helper()
			body, id := get(path, token, status)
			if id == "" || !strings.Contains(body, id) || (reason == "artifact_too_large") != strings.Contains(body, "4 GiB") {
				t.Errorf("%s: request ID %q, body %s", path, id, body)
			}
			raw := desktopAPI(t, site, "GET", "requests/"+id, "", 200)
			var record struct {
				Events []struct {
					Kind     audit.Kind
					Consumer struct{ ID string }
					Decision audit.DecisionFacts
				}
			}
			if err := json.Unmarshal([]byte(raw), &record); err != nil || len(record.Events) != 1 {
				t.Fatalf("request %s: %v, %s", id, err, raw)
			}
			ev := record.Events[0]
			if ev.Consumer.ID != "anonymous" || ev.Kind != audit.ArtifactRefused || ev.Decision.Effect != effect || string(ev.Decision.Reason) != reason {
				t.Errorf("%s: expected anonymous refusal %s, got %s", path, reason, raw)
			}
			return raw
		}

		desktopAPI(t, site, "POST", "rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"pad"},
			"versions":{"ranges":[{"introduced":"1.0.0-0","fixed":"1.0.0-rc"}]}},
			"scope":{"kind":"everyone"},"action":"block_hard"}`, 201)
		for _, v := range blocked {
			if raw := refused("/npm"+tarPath(v), "", 403, "rule_block_hard", core.EffectBlock); !strings.Contains(raw, v) {
				t.Errorf("missing exact prerelease %s: %s", v, raw)
			}
		}
		checkAllowed := func() {
			if body, _ := get("/npm"+tarPath(allowed), "", 200); body != tarball {
				t.Errorf("control tarball: %q", body)
			}
		}
		checkAllowed()
		refused("/npm"+tarPath("2.0.0"), "", 502, "upstream_failed", core.EffectAllow)
		refused("/npm"+tarPath("3.0.0"), "", 502, "artifact_too_large", core.EffectAllow)

		token, _ := get("/v2/token?scope=repository:images/team/app:pull", "", 200)
		var grant struct{ Token string }
		if err := json.Unmarshal([]byte(token), &grant); err != nil || grant.Token == "" {
			t.Fatalf("anonymous token: %v", err)
		}
		get(image+"manifests/latest", grant.Token, 200)
		if raw := refused(image+"blobs/"+digest, grant.Token, 502, "artifact_too_large", core.EffectAllow); !strings.Contains(raw, digest) {
			t.Errorf("missing refused blob: %s", raw)
		}
		checkAllowed()
		if got := served.Load(); got != 1 {
			t.Errorf("expected only the first allowed tarball to reach upstream, got %d fetches", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

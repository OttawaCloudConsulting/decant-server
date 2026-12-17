// SPDX-License-Identifier: AGPL-3.0-or-later

// Package agentfixture supplies local upstreams to the Desktop route tests and
// the agentfixture launcher. Neither release entry point imports it.
package agentfixture

import (
	"archive/zip"
	"bytes"
	"context"
	"embed"
	"io/fs"
	"net/http"
	"path"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

//go:embed osv/*/*.json
var records embed.FS

type Fixture struct {
	ReportOnly, Offline bool
	Registry            *Registry
}

func (f Fixture) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", f.Registry)
	mux.HandleFunc("GET /{eco}/all.zip", func(w http.ResponseWriter, r *http.Request) {
		eco := r.PathValue("eco")
		if f.Offline && eco == "npm" {
			http.Error(w, "offline", 503)
			return
		}
		dir, err := fs.Sub(records, path.Join("osv", eco))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		if z.AddFS(dir) != nil || z.Close() != nil {
			http.Error(w, "fixture export failed", 500)
			return
		}
		w.Write(buf.Bytes())
	})
	mux.HandleFunc("GET /{eco}/modified_id.csv", func(http.ResponseWriter, *http.Request) {})
	return mux
}

// Prepare waits for a complete snapshot before exposing the first check.
func (f Fixture) Prepare(ctx context.Context, pol *policy.Service, sources map[core.Ecosystem]*osv.Source, coverage *findings.Coverage) error {
	for eco, src := range sources {
		if f.Offline && eco == core.NPM {
			continue
		}
		if _, err := src.Sync(ctx); err != nil {
			return err
		}
	}
	for digest, children := range f.Registry.indexes {
		if err := coverage.Track(ctx, digest, children, false); err != nil {
			return err
		}
	}
	if f.ReportOnly {
		s := pol.Current()
		settings := s.Settings()
		settings.ReportOnly["npm"] = true
		return pol.PutSettings(ctx, identity.Actor{ID: "desktop"}, s.Gen(), settings)
	}
	return nil
}

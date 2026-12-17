// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

const maxQueryBody = 1 << 20 // 1 MiB both on the wire and after decompression

var errQueryEncoding = errors.New("unsupported advisory query encoding")

func queryBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.ContentLength > maxQueryBody {
		return nil, &http.MaxBytesError{Limit: maxQueryBody}
	}
	body := http.MaxBytesReader(w, r.Body, maxQueryBody)
	switch strings.ToLower(strings.TrimSpace(strings.Join(r.Header.Values("Content-Encoding"), ","))) {
	case "", "identity":
	case "gzip":
		z, err := gzip.NewReader(body)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		body = http.MaxBytesReader(w, z, maxQueryBody)
	default:
		return nil, errQueryEncoding
	}
	return io.ReadAll(body)
}

// advisoryQuery runs after identification and rate limiting. Like a lockfile check
// it reads only policy and local findings, even for packages never requested here.
func (g *gateway) advisoryQuery(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := c.a.(adapter.AdvisoryQuerier)
	if !ok {
		g.reply(w, c.id, http.StatusNotFound, "not found")
		return
	}
	body, err := queryBody(w, r)
	var packages []adapter.PackageQuery
	if err == nil {
		packages, err = a.ParseAdvisoryQuery(body)
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &tooBig), errors.Is(err, adapter.ErrQueryTooLarge):
			g.reply(w, c.id, http.StatusRequestEntityTooLarge, "advisory query too large")
		case errors.Is(err, errQueryEncoding):
			g.reply(w, c.id, http.StatusUnsupportedMediaType, "unsupported advisory query encoding")
		default:
			g.reply(w, c.id, http.StatusBadRequest, "invalid advisory query")
		}
		return
	}

	qs := make([]policy.Query, len(packages))
	for i, p := range packages {
		qs[i] = policy.Query{Consumer: c.consumer, Repo: c.repo, Package: p.Package, Versions: p.Versions}
	}
	decideCalls.Add(int64(len(qs)))
	results, err := g.eng.DecideMany(r.Context(), qs)
	if err != nil {
		g.fail(w, r, c.id, http.StatusServiceUnavailable, "findings unavailable", err)
		return
	}
	resp, err := a.RenderAdvisoryQuery(results)
	if err != nil {
		g.fail(w, r, c.id, http.StatusInternalServerError, "the advisory query could not be rendered", err)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Authorization")
	write(w, resp)
}

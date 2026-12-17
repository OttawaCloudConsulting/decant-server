// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const kevURL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

type kevEntry struct {
	ID      string `json:"cveID"`
	Vendor  string `json:"vendorProject"`
	Product string `json:"product"`
	Title   string `json:"vulnerabilityName"`
	Added   string `json:"dateAdded"`
}

type watchlist struct {
	Entries []kevEntry `json:"entries"`
	Weekly  int        `json:"weekly"`
	Checked time.Time  `json:"checked,omitzero"`
	Stale   bool       `json:"stale"`
}

type kevFeed struct {
	mu   sync.Mutex
	url  string
	next time.Time
	last watchlist
}

// One bounded download serves all dashboard readers, even if the first browser leaves.
func (f *kevFeed) read() watchlist {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now().UTC()
	if !now.Before(f.next) {
		snapshot, err := downloadKEV(f.url, now)
		if err != nil {
			slog.Warn("CISA watchlist unavailable", "err", err)
			f.next = now.Add(5 * time.Minute)
			f.last.Stale = true
		} else {
			f.next = now.Add(time.Hour)
			f.last = snapshot
		}
	}
	if now.Sub(f.last.Checked) > 24*time.Hour {
		return watchlist{Entries: []kevEntry{}, Stale: true}
	}
	return f.last
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func downloadKEV(url string, now time.Time) (watchlist, error) {
	client := http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Get(url)
	if err != nil {
		return watchlist{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return watchlist{}, errors.New(res.Status)
	}
	const maxSize = 8 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil {
		return watchlist{}, err
	}
	if len(body) > maxSize {
		return watchlist{}, errors.New("catalog exceeds 8 MiB")
	}
	var catalog struct {
		Entries []kevEntry `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &catalog); err != nil {
		return watchlist{}, err
	}
	slices.SortStableFunc(catalog.Entries, func(a, b kevEntry) int { return strings.Compare(b.Added, a.Added) })
	out := watchlist{Checked: now}
	since, today := now.AddDate(0, 0, -6).Format(time.DateOnly), now.Format(time.DateOnly)
	seen := map[string]bool{}
	for _, entry := range catalog.Entries {
		if _, err := time.Parse(time.DateOnly, entry.Added); err != nil || entry.Added > today || !cveID.MatchString(entry.ID) || entry.Product == "" || entry.Title == "" || seen[entry.ID] {
			continue
		}
		seen[entry.ID] = true
		if entry.Added >= since {
			out.Weekly++
		}
		if len(out.Entries) < 10 {
			out.Entries = append(out.Entries, entry)
		}
	}
	if len(out.Entries) == 0 {
		return watchlist{}, errors.New("no valid catalog entries")
	}
	return out, nil
}

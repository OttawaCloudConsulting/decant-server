// SPDX-License-Identifier: AGPL-3.0-or-later

package nuget_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// This file is the VulnerabilityInfo resource's schema, from
// https://learn.microsoft.com/nuget/api/vulnerability-info, written as checks. A document passes
// when it decodes with no unknown member, meets every documented rule, and encodes back to the
// same JSON. Two rules follow dotnet 11.0.100, measured, where it departs from the page: an empty
// page is "{}", since dotnet reports NU1900 for the documented "[]", and severity may be -1,
// NuGet's Unknown, which dotnet prints as "unknown severity" with NU1900.

var pageNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// indexErrors checks a vulnerability index: an array of 1 to 16 pages, each with a unique
// @name, an absolute @id, an ISO 8601 @updated and an optional comment.
func indexErrors(body []byte) []error {
	var index []struct {
		Name    *string `json:"@name"`
		ID      *string `json:"@id"`
		Updated *string `json:"@updated"`
		Comment *string `json:"comment,omitempty"`
	}
	if err := strict(body, &index); err != nil {
		return []error{err}
	}
	var errs []error
	if len(index) < 1 || len(index) > 16 {
		errs = append(errs, fmt.Errorf("index has %d pages, want 1 to 16", len(index)))
	}
	names := map[string]bool{}
	for i, p := range index {
		switch {
		case p.Name == nil || !pageNameRE.MatchString(*p.Name):
			errs = append(errs, fmt.Errorf("page %d: @name %v is not 1 to 32 of A-Z a-z 0-9 - _", i, p.Name))
		case names[strings.ToLower(*p.Name)]:
			errs = append(errs, fmt.Errorf("page %d: @name %q repeats", i, *p.Name))
		default:
			names[strings.ToLower(*p.Name)] = true
		}
		if u, err := absolute(p.ID); err != nil {
			errs = append(errs, fmt.Errorf("page %d: @id: %v", i, err))
		} else if u.Scheme != "http" && u.Scheme != "https" {
			errs = append(errs, fmt.Errorf("page %d: @id %s is not http or https", i, u))
		}
		if p.Updated == nil {
			errs = append(errs, fmt.Errorf("page %d: no @updated", i))
		} else if _, err := time.Parse(time.RFC3339, *p.Updated); err != nil {
			errs = append(errs, fmt.Errorf("page %d: @updated: %v", i, err))
		}
	}
	return append(errs, roundTrip(body, index)...)
}

// pageErrors checks a vulnerability page: an object keyed by lowercase package id, each holding
// entries with a severity, an absolute url and a NuGet version range. decant writes only exact
// ranges, so a range here must be "[<version>]".
func pageErrors(body []byte) []error {
	var page map[string][]struct {
		Severity *int    `json:"severity"`
		URL      *string `json:"url"`
		Versions *string `json:"versions"`
	}
	if err := strict(body, &page); err != nil {
		return []error{err}
	}
	if page == nil {
		return []error{fmt.Errorf("page is %s, want an object", body)}
	}
	nuget, _ := vercmp.For(core.NuGet)
	var errs []error
	for id, entries := range page {
		if id != strings.ToLower(id) || id == "" {
			errs = append(errs, fmt.Errorf("key %q is not a lowercase id", id))
		}
		for i, e := range entries {
			if e.Severity == nil || *e.Severity < -1 || *e.Severity > 3 {
				errs = append(errs, fmt.Errorf("%s %d: severity %v is not -1 to 3", id, i, e.Severity))
			}
			if _, err := absolute(e.URL); err != nil {
				errs = append(errs, fmt.Errorf("%s %d: url: %v", id, i, err))
			}
			v, ok := "", e.Versions != nil
			if ok {
				v, ok = strings.CutPrefix(*e.Versions, "[")
				v, ok = strings.CutSuffix(v, "]")
			}
			if _, err := nuget.Parse(v); !ok || err != nil {
				errs = append(errs, fmt.Errorf("%s %d: versions %v is not an exact range", id, i, e.Versions))
			}
		}
	}
	return append(errs, roundTrip(body, page)...)
}

func strict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("data after the document")
	}
	return nil
}

func absolute(s *string) (*url.URL, error) {
	if s == nil {
		return nil, fmt.Errorf("missing")
	}
	u, err := url.Parse(*s)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, fmt.Errorf("%q is not an absolute URL", *s)
	}
	return u, nil
}

// roundTrip encodes v and compares it with body as JSON values.
func roundTrip(body []byte, v any) []error {
	again, err := json.Marshal(v)
	if err != nil {
		return []error{err}
	}
	var a, b any
	if json.Unmarshal(body, &a) != nil || json.Unmarshal(again, &b) != nil || !reflect.DeepEqual(a, b) {
		return []error{fmt.Errorf("%s encodes back as %s", body, again)}
	}
	return nil
}

func checkIndex(t *testing.T, body []byte) {
	t.Helper()
	for _, err := range indexErrors(body) {
		t.Errorf("vulnerability index: %v", err)
	}
}

func checkPage(t *testing.T, body []byte) {
	t.Helper()
	for _, err := range pageErrors(body) {
		t.Errorf("vulnerability page: %v", err)
	}
}

// TestSchemaRejects shows that the checks above fail documents that break the schema.
func TestSchemaRejects(t *testing.T) {
	const page = `"@name":"p","@id":"https://x.test/p.json","@updated":"2026-12-08T00:00:00Z"`
	for _, body := range []string{
		`[]`,
		`{}`,
		`[{` + page + `,"extra":1}]`,
		`[{"@name":"p","@id":"https://x.test/p.json"}]`,
		`[{"@name":"p","@id":"/p.json","@updated":"2026-12-08T00:00:00Z"}]`,
		`[{"@name":"a.b","@id":"https://x.test/p.json","@updated":"2026-12-08T00:00:00Z"}]`,
		`[{"@name":"p","@id":"https://x.test/p.json","@updated":"yesterday"}]`,
		`[{` + page + `},{` + strings.Replace(page, `"p"`, `"P"`, 1) + `}]`,
	} {
		if len(indexErrors([]byte(body))) == 0 {
			t.Errorf("index %s passed", body)
		}
	}
	for _, body := range []string{
		`[]`,
		`null`,
		`{"Polly":[{"url":"https://x.test/a","severity":1,"versions":"[1.0.0]"}]}`,
		`{"polly":[{"url":"https://x.test/a","severity":4,"versions":"[1.0.0]"}]}`,
		`{"polly":[{"url":"a","severity":1,"versions":"[1.0.0]"}]}`,
		`{"polly":[{"url":"https://x.test/a","versions":"[1.0.0]"}]}`,
		`{"polly":[{"url":"https://x.test/a","severity":1,"versions":"1.0.0"}]}`,
		`{"polly":[{"url":"https://x.test/a","severity":1,"versions":"[1.0.0]","id":"x"}]}`,
	} {
		if len(pageErrors([]byte(body))) == 0 {
			t.Errorf("page %s passed", body)
		}
	}
}

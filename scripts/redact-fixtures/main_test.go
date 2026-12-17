// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	in := `{
  "author": {"name": "Jane Roe", "email": "jane@roe.example", "url": "https://roe.example"},
  "maintainers": [{"name": "jroe", "email": "jane@roe.example"}],
  "users": {"jroe": true, "kdoe": true},
  "authors": "Jane Roe, App vNext",
  "publisher": "The Apache Software Foundation",
  "copyright": "Copyright © Jane Roe 2008",
  "ownership": {"organization": null, "roles": [{"role": "Owner", "user": "jroe"}]},
  "readme": "` + strings.Repeat("x", maxText+1) + `",
  "description": "Short.",
  "deprecated": "Ask jane@roe.example, not pkg@4.1.116.Final",
  "packages": {"node_modules/old": {"deprecated": "` + strings.Repeat("y", maxText+1) + `"}},
  "version": 1.0
}`
	want := `{
  "author": {"name": "Example Maintainer", "email": "maintainer@example.invalid", "url": "https://example.invalid/maintainer"},
  "maintainers": [{"name": "Example Maintainer", "email": "maintainer@example.invalid"}],
  "users": {"example-user-1": true, "example-user-2": true},
  "authors": "Example Maintainer, App vNext",
  "publisher": "The Apache Software Foundation",
  "copyright": "Copyright (c) Example Maintainer",
  "ownership": {"organization": null, "roles": [{"role": "Owner", "user": "example-user"}]},
  "readme": "Trimmed from the recorded response.",
  "description": "Short.",
  "deprecated": "Ask maintainer@example.invalid, not pkg@4.1.116.Final",
  "packages": {"node_modules/old": {"deprecated": "Trimmed from the recorded response."}},
  "version": 1.0
}`
	got, _, err := redact([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("redact:\n%s\nwant:\n%s", got, want)
	}
	if again, n, err := redact(got); err != nil || n != 0 || string(again) != want {
		t.Errorf("second redact changed %d strings, err %v", n, err)
	}
}

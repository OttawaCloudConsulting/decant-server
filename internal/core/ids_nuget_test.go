// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"encoding/json"
	"os"
	"testing"
)

func TestNuGetNameRule(t *testing.T) {
	tests := []struct{ name, want string }{
		{"Newtonsoft.Json", "newtonsoft.json"},
		{"newtonsoft.json", "newtonsoft.json"},
		{"AWSSDK.S3", "awssdk.s3"},
		// A look-alike id from a MAL- record, with Cyrillic о and ԁ, keeps its letters.
		{"Cоstura.Foԁy", "cоstura.foԁy"},
	}
	for _, tt := range tests {
		if got := NuGet.NormalizeName(tt.name); got != tt.want {
			t.Errorf("NuGet.NormalizeName(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
	if NameRules[NuGet].ASCII {
		t.Error("NuGet's name rule refuses non-ASCII ids, so no rule can name a look-alike")
	}
}

// TestNuGetNamesMatchDotnet checks NormalizeName on every package name in the OSV NuGet export
// against the lower-case form that .NET's string.ToLowerInvariant gives it, as the NuGet client
// lowers ids. scripts/vercmp-crosscheck recorded the fixture.
func TestNuGetNamesMatchDotnet(t *testing.T) {
	b, err := os.ReadFile("testdata/nuget-names.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Dotnet string      `json:"dotnet"`
		Names  [][2]string `json:"names"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Names) < 1491 {
		t.Fatalf("fixture holds %d names, want the export's 1,491", len(f.Names))
	}
	for _, n := range f.Names {
		if got := NuGet.NormalizeName(n[0]); got != n[1] {
			t.Errorf("NuGet.NormalizeName(%q) = %q; %s's ToLowerInvariant gives %q", n[0], got, f.Dotnet, n[1])
		}
	}
}

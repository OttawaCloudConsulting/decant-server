// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import "testing"

func TestNormalizeName(t *testing.T) {
	tests := []struct {
		eco        Ecosystem
		name, want string
	}{
		{PyPI, "Foo.Bar__baz", "foo-bar-baz"},
		{PyPI, "Django", "django"},
		{PyPI, "oslo.concurrency", "oslo-concurrency"},
		{PyPI, "a-_.-b", "a-b"},
		{PyPI, "requests", "requests"},
		{PyPI, "JSONStream", "jsonstream"},
		{NPM, "JSONStream", "JSONStream"},
		{NPM, "@scope/Foo.Bar__baz", "@scope/Foo.Bar__baz"},
		{Maven, "org.apache.commons:commons-lang3", "org.apache.commons:commons-lang3"},
		{Maven, "org.Mule.Tools:Mule-Tools", "org.Mule.Tools:Mule-Tools"},
		{"oci", "Library/Ubuntu", "Library/Ubuntu"},
	}
	for _, tt := range tests {
		if got := tt.eco.NormalizeName(tt.name); got != tt.want {
			t.Errorf("%s.NormalizeName(%q) = %q, want %q", tt.eco, tt.name, got, tt.want)
		}
	}
}

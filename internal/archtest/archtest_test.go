// SPDX-License-Identifier: AGPL-3.0-or-later

package archtest_test

import (
	"cmp"
	"slices"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/archtest"
)

type fileImport struct{ File, Import string }

func compareFileImport(a, b fileImport) int {
	return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Import, b.Import))
}

func TestFixture(t *testing.T) {
	vs, err := archtest.Check("testdata/fixture")
	if err != nil {
		t.Fatal(err)
	}
	want := []fileImport{
		{"internal/adapter/stub/stub.go", "net/http"},
		{"internal/adapter/stub/stub.go", "example.com/fixture/internal/store"},
		{"internal/cache/cache.go", "example.com/fixture/internal/adapter/npm"},
		{"internal/policy/policy.go", "example.com/fixture/internal/report"},
		{"internal/vercmp/vercmp.go", "example.com/fixture/internal/store"},
		{"internal/vercmp/vercmp.go", "github.com/tidwall/gjson"},
		{"internal/policy/policy.go", "github.com/lib/pq"},
		{"internal/cache/cache.go", "github.com/aws/aws-sdk-go-v2/service/s3"},
		{"internal/adapter/stub/stub_extra.go", "os"},
		{"internal/adapter/stub/stub_cgo.go", "C"},
		{"internal/adapter/stub/stub_more.go", "crypto/tls"},
		{"internal/adapter/stub/stub_more.go", "path/filepath"},
		{"internal/adapter/stub/stub_more.go", "github.com/tidwall/gjson"},
		{"internal/adapter/adaptertest/adaptertest.go", "example.com/fixture/internal/adapter/npm"},
		{"internal/identity/oidc/oidc.go", "github.com/go-jose/go-jose/v4"},
		{"internal/identity/oidc/oidc.go", "example.com/fixture/internal/core"},
		{"internal/lockfile/lockfile.go", "github.com/tidwall/gjson"},
		{"internal/lockfile/lockfile.go", "example.com/fixture/internal/store"},
		{"internal/ui/ui.go", "github.com/tidwall/gjson"},
		{"internal/ui/ui.go", "example.com/fixture/internal/core"},
	}
	var got []fileImport
	for _, v := range vs {
		if v.Rule == "" {
			t.Errorf("%v: empty rule name", v)
		}
		got = append(got, fileImport{v.File, v.Import})
	}
	slices.SortFunc(want, compareFileImport)
	slices.SortFunc(got, compareFileImport)
	if !slices.Equal(got, want) {
		t.Errorf("violations differ\n got: %v\nwant: %v", got, want)
	}
}

func TestRealTree(t *testing.T) {
	vs, err := archtest.Check("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

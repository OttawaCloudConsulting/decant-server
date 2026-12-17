// SPDX-License-Identifier: AGPL-3.0-or-later

package archtest_test

import (
	"slices"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/archtest"
)

func TestTablesFixture(t *testing.T) {
	vs, err := archtest.CheckTables("testdata/fixture")
	if err != nil {
		t.Fatal(err)
	}
	want := []archtest.TableViolation{
		{File: "internal/policy/sql.go", Line: 9, From: "internal/policy", Table: "osv_advisory"},
		{File: "internal/policy/sql.go", Line: 10, From: "internal/policy", Table: "osv_affected"},
		{File: "internal/policy/sql.go", Line: 12, From: "internal/policy", Table: "cache_x"},
	}
	if !slices.Equal(vs, want) {
		t.Errorf("violations differ\n got: %v\nwant: %v", vs, want)
	}
}

func TestTablesRealTree(t *testing.T) {
	vs, err := archtest.CheckTables("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

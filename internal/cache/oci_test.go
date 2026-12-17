// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func imageSum(body string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body)))
}

func TestImageBlobSharedFill(t *testing.T) {
	f := newFixture(t, 0)
	body := strings.Repeat("layer", 200000)
	digest, size := imageSum(body), int64(len(body))
	images := []string{"team/a", "team/b"}
	for _, image := range images {
		f.put(t, "v2/"+image+"/blobs/"+digest, "", []byte(body))
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			e, err := f.c.ImageBlob(t.Context(), repo, images[i%2], digest, size)
			if err != nil || "sha256:"+e.Blob.String() != digest || e.Size != size || e.Integrity.Algorithm != core.SHA256 {
				t.Errorf("ImageBlob = %+v, %v", e, err)
			}
		})
	}
	wg.Wait()
	if _, err := f.c.ImageBlob(t.Context(), repo, images[0], digest, size+1); !errors.Is(err, cache.ErrIntegrity) {
		t.Fatalf("wrong size on a hit: %v", err)
	}
	if len(f.requests(t)) != 1 || len(f.blobFiles(t)) != 1 || f.count(t, "cache_artifact") != 1 {
		t.Fatal("shared layer should have one GET, one file and one catalog entry")
	}
	if f.count(t, "cache_image_parent") != 0 {
		t.Fatal("a scan admitted a manifest")
	}
}

func TestImageBlobIntegrity(t *testing.T) {
	f := newFixture(t, 0)
	digest := imageSum("layer")
	for _, tc := range []struct {
		body string
		size int64
	}{
		{"wrong", 5}, {"layer", 4}, {"layer", 6}, {"layer", 0},
	} {
		f.put(t, "v2/team/a/blobs/"+digest, "", []byte(tc.body))
		if _, err := f.c.ImageBlob(t.Context(), repo, "team/a", digest, tc.size); !errors.Is(err, cache.ErrIntegrity) {
			t.Errorf("ImageBlob(%q, %d): %v", tc.body, tc.size, err)
		}
		if len(f.blobFiles(t)) != 0 || f.count(t, "cache_artifact") != 0 {
			t.Fatal("invalid layer left bytes or a catalog entry")
		}
	}
	for _, bad := range []string{"", "sha256:ab", "sha512:" + digest[7:], strings.ToUpper(digest), digest + "/other"} {
		if _, err := f.c.ImageBlob(t.Context(), repo, "team/a", bad, 5); !errors.Is(err, cache.ErrIntegrity) {
			t.Errorf("ImageBlob(%q): %v", bad, err)
		}
	}
	if _, err := f.c.ImageBlob(t.Context(), repo, "team/a", digest, -1); !errors.Is(err, cache.ErrIntegrity) {
		t.Errorf("negative size: %v", err)
	}
	if _, err := f.c.ImageBlob(t.Context(), repo, "../other", digest, 5); !errors.Is(err, cache.ErrIntegrity) {
		t.Errorf("invalid image: %v", err)
	}
	if got := len(f.requests(t)); got != 4 {
		t.Errorf("got %d GETs, want only the four valid descriptors", got)
	}
}

func checkImageParents(t *testing.T, c *cache.Cache, id core.RepoID, who core.Consumer, image, digest string, now time.Time, want ...cache.ImageParent) {
	t.Helper()
	got, err := c.ImageParents(t.Context(), id, who, image, digest, now)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("ImageParents(%s, %+v, %s, %s) = %v, %v, want %v", id, who, image, digest, got, err, want)
	}
}

func TestImageParentsScope(t *testing.T) {
	f := newFixture(t, 0)
	now := time.Now()
	digest, manifest := imageSum("layer"), imageSum("manifest")
	user := core.Consumer{Kind: core.ConsumerUser, ID: "alice", Credential: "first"}
	anon := core.Consumer{Kind: core.ConsumerAnonymous, ID: core.AnonymousID, Source: netip.MustParseAddr("192.0.2.1")}
	for _, who := range []core.Consumer{user, anon} {
		if err := f.c.AdmitImage(t.Context(), repo, who, "team/a", manifest, map[string]cache.ImageReference{digest: {Size: 5}}, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		checkImageParents(t, f.c, repo, who, "team/a", digest, now, cache.ImageParent{Manifest: manifest, Size: 5})
		checkImageParents(t, f.c, "other", who, "team/a", digest, now)
		checkImageParents(t, f.c, repo, who, "team/b", digest, now)
		checkImageParents(t, f.c, repo, who, "team/a", imageSum("other"), now)
	}
	for _, other := range []core.Consumer{
		{Kind: core.ConsumerUser, ID: user.ID, Credential: "second"},
		{Kind: core.ConsumerUser, ID: "bob", Credential: user.Credential},
		{Kind: core.ConsumerService, ID: user.ID, Credential: user.Credential},
		{Kind: core.ConsumerAnonymous, ID: core.AnonymousID, Source: netip.MustParseAddr("192.0.2.2")},
	} {
		checkImageParents(t, f.c, repo, other, "team/a", digest, now)
	}
	for _, incomplete := range []core.Consumer{{}, {Kind: core.ConsumerAnonymous, ID: core.AnonymousID}, {Kind: core.ConsumerUser, ID: user.ID}} {
		if err := f.c.AdmitImage(t.Context(), repo, incomplete, "team/a", manifest, map[string]cache.ImageReference{digest: {Size: 5}}, now.Add(time.Minute)); err == nil {
			t.Errorf("admitted incomplete identity %+v", incomplete)
		}
	}
}

func TestImageParentsRenewalAndExpiry(t *testing.T) {
	f := newFixture(t, 0)
	who := core.Consumer{Kind: core.ConsumerService, ID: "ci", Credential: "token"}
	first, second := imageSum("one"), imageSum("two")
	shared, config := imageSum("layer"), imageSum("config")
	until := time.Now().Add(time.Minute)
	admit := func(manifest string, blobs map[string]cache.ImageReference, expiry time.Time) {
		t.Helper()
		if err := f.c.AdmitImage(t.Context(), repo, who, "a", manifest, blobs, expiry); err != nil {
			t.Fatal(err)
		}
	}
	admit(first, map[string]cache.ImageReference{shared: {Size: 5}, config: {Size: 6}}, until)
	admit(second, map[string]cache.ImageReference{shared: {Size: 5}}, until)
	admit(second, map[string]cache.ImageReference{shared: {Size: 5}}, until.Add(time.Minute))
	if err := f.c.AdmitImage(t.Context(), repo, who, "a", first, map[string]cache.ImageReference{shared: {Size: 5}, "bad": {Size: 1}}, until); !errors.Is(err, cache.ErrIntegrity) {
		t.Fatalf("invalid replacement: %v", err)
	}
	a, b := cache.ImageParent{Manifest: first, Size: 5}, cache.ImageParent{Manifest: second, Size: 5}
	if a.Manifest > b.Manifest {
		a, b = b, a
	}
	checkImageParents(t, f.c, repo, who, "a", shared, until.Add(-1), a, b)
	checkImageParents(t, f.c, repo, who, "a", config, until.Add(-1), cache.ImageParent{Manifest: first, Size: 6})
	checkImageParents(t, f.c, repo, who, "a", shared, until, cache.ImageParent{Manifest: second, Size: 5})
	checkImageParents(t, f.c, repo, who, "a", config, until)
	checkImageParents(t, f.c, repo, who, "a", shared, until.Add(time.Minute))

	// Move the stored expiry into the past to exercise cleanup without a sleep.
	if err := f.db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec("UPDATE cache_image_parent SET expires_at = 0 WHERE manifest = ?", first)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	admit(second, map[string]cache.ImageReference{shared: {Size: 5}}, until)
	if n := f.count(t, "cache_image_parent"); n != 1 {
		t.Errorf("got %d references after pruning, want 1", n)
	}
}

func TestAttestationAdmission(t *testing.T) {
	f := newFixture(t, 0)
	user := core.Consumer{Kind: core.ConsumerUser, ID: "alice", Credential: "first"}
	index, att, platform := imageSum("index"), imageSum("attestation"), imageSum("platform")
	refs := map[string]cache.ImageReference{att: {Size: 12, Subject: platform, IsManifest: true}}
	until := time.Now().Add(time.Minute)
	if err := f.c.AdmitImage(t.Context(), repo, user, "a", index, refs, until); err != nil {
		t.Fatal(err)
	}
	checkImageParents(t, f.c, repo, user, "a", att, time.Now())
	check := func(who core.Consumer, now time.Time, want ...cache.ImageParent) {
		t.Helper()
		got, err := f.c.AttestationParents(t.Context(), repo, who, "a", att, now)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("attestation parents = %+v, %v, want %+v", got, err, want)
		}
	}
	check(user, until.Add(-1), cache.ImageParent{Manifest: index, Subject: platform, Size: 12})
	check(user, until)
	user.Credential = "second"
	check(user, time.Now())
}

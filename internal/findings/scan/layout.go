// SPDX-License-Identifier: AGPL-3.0-or-later

package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
)

const ociManifest = "application/vnd.oci.image.manifest.v1+json"

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func parseManifest(img Image) (manifest, error) {
	var m manifest
	if fmt.Sprintf("sha256:%x", sha256.Sum256(img.Manifest)) != img.Digest {
		return m, errors.New("scan: manifest digest mismatch")
	}
	if err := json.Unmarshal(img.Manifest, &m); err != nil {
		return m, err
	}
	if m.MediaType == "" {
		m.MediaType = ociManifest
	}
	if m.SchemaVersion != 2 || m.Layers == nil || (m.MediaType != ociManifest && m.MediaType != "application/vnd.docker.distribution.manifest.v2+json") {
		return m, errors.New("scan: expected one image manifest")
	}
	for _, d := range append([]descriptor{m.Config}, m.Layers...) {
		if !digestPattern.MatchString(d.Digest) || d.Size < 0 || d.Size == math.MaxInt64 {
			return m, errors.New("scan: invalid blob descriptor")
		}
	}
	return m, nil
}

// layout materializes a single-manifest OCI layout. The original manifest
// preserves layer order and repetitions, even though each blob is fetched once.
func (s *Source) layout(ctx context.Context, dir string, img Image) (string, error) {
	m, err := parseManifest(img)
	if err != nil {
		return "", err
	}
	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0700); err != nil {
		return "", err
	}
	seen := make(map[string]int64)
	for _, d := range append([]descriptor{m.Config}, m.Layers...) {
		if size, ok := seen[d.Digest]; ok {
			if size != d.Size {
				return "", errors.New("scan: conflicting blob sizes")
			}
			continue
		}
		if err := s.writeBlob(ctx, blobs, img, d); err != nil {
			return "", err
		}
		seen[d.Digest] = d.Size
	}
	if err := os.WriteFile(filepath.Join(blobs, img.Digest[len("sha256:"):]), img.Manifest, 0600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0600); err != nil {
		return "", err
	}
	index := struct {
		SchemaVersion int          `json:"schemaVersion"`
		Manifests     []descriptor `json:"manifests"`
	}{2, []descriptor{{m.MediaType, img.Digest, int64(len(img.Manifest))}}}
	data, err := json.Marshal(index)
	if err != nil {
		return "", err
	}
	return m.Config.Digest, os.WriteFile(filepath.Join(dir, "index.json"), data, 0600)
}

func (s *Source) writeBlob(ctx context.Context, blobs string, img Image, d descriptor) error {
	r, err := s.fetch(ctx, img, d.Digest, d.Size)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := os.Create(filepath.Join(blobs, d.Digest[len("sha256:"):]))
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, d.Size+1))
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if n != d.Size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != d.Digest {
		return fmt.Errorf("scan: blob %s failed verification", d.Digest)
	}
	return nil
}

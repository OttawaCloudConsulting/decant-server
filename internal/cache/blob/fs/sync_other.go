// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package fs

import (
	"errors"
	"os"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
)

// publish moves a finished staged file to its canonical path.
func publish(staged, final string, _ blob.Digest) error { return os.Rename(staged, final) }

// syncDir makes a rename into dir durable.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

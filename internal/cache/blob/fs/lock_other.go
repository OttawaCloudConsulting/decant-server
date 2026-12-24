// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix && !windows

package fs

import (
	"context"
	"errors"
	"os"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
)

func lockDirectory(root string) (*os.File, error) { return os.Open(root) }

func (s *Store) Bind(database, id string) error { return nil }

func (s *Store) Purge(context.Context, string, string, func() error) (blob.PurgeResult, error) {
	return blob.PurgeResult{}, errors.New("desktop cache purge requires Unix")
}

func (s *Store) Usage(context.Context) (int64, error) {
	return 0, errors.New("desktop cache usage requires Unix")
}

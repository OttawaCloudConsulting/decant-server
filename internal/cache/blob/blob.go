// SPDX-License-Identifier: AGPL-3.0-or-later

// Package blob is the interface to the storage that holds cached bytes. Every blob is immutable
// and named by the SHA-256 digest of its content, so writing the same bytes twice is harmless.
package blob

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
)

type Digest [32]byte

func (d Digest) String() string { return hex.EncodeToString(d[:]) }

// ParseDigest reads the form String writes.
func ParseDigest(s string) (Digest, error) {
	var d Digest
	if hex.DecodedLen(len(s)) != len(d) {
		return d, fmt.Errorf("blob: digest %q is not 64 hex digits", s)
	}
	_, err := hex.Decode(d[:], []byte(s))
	return d, err
}

type PurgeResult struct {
	RemovedBytes int64 `json:"removed_bytes"`
	Skipped      int   `json:"skipped"`
}

type Store interface {
	// Stage starts a blob. None of its bytes can be opened until Commit.
	Stage(ctx context.Context) (Staged, error)
	// Open reads a committed blob. The error wraps fs.ErrNotExist when no blob has that digest.
	Open(ctx context.Context, d Digest) (io.ReadCloser, error)
}

type Staged interface {
	io.Writer
	// Commit makes the bytes written so far durable and readable under their digest.
	Commit(ctx context.Context) (Digest, error)
	// Abort discards the staged bytes. After Commit or a previous Abort it does nothing.
	Abort() error
}

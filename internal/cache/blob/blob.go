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
	if len(s) != 64 {
		return d, hex.ErrLength
	}
	for i := range 32 {
		hi, ok1 := fromHexChar(s[i*2])
		if !ok1 {
			return d, hex.InvalidByteError(s[i*2])
		}
		lo, ok2 := fromHexChar(s[i*2+1])
		if !ok2 {
			return d, hex.InvalidByteError(s[i*2+1])
		}
		d[i] = hi<<4 | lo
	}
	return d, nil
}

func fromHexChar(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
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

// RangeReader is an optional interface implemented by Stores that can stream a byte range of a
// committed blob directly from storage without reading preceding bytes into memory. When length
// is negative, the returned reader streams from offset through the end of the blob.
type RangeReader interface {
	OpenRange(ctx context.Context, d Digest, offset, length int64) (io.ReadCloser, error)
}

type Staged interface {
	io.Writer
	// Commit makes the bytes written so far durable and readable under their digest.
	Commit(ctx context.Context) (Digest, error)
	// Abort discards the staged bytes. After Commit or a previous Abort it does nothing.
	Abort() error
}

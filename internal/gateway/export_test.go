// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import "time"

// SetWriteBounds shortens the per-chunk write deadline for a test and returns a function that
// restores the defaults. Call it before starting a server.
func SetWriteBounds(chunk int64, timeout time.Duration) (restore func()) {
	oldChunk, oldTimeout := writeChunk, writeTimeout
	writeChunk, writeTimeout = chunk, timeout
	return func() { writeChunk, writeTimeout = oldChunk, oldTimeout }
}

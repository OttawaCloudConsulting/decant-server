// SPDX-License-Identifier: AGPL-3.0-or-later

// Package lockfile reads an uploaded lockfile or SBOM into the package versions that it names
// (decision 9 of the sixth slice). It parses untrusted bytes, so it imports only the standard
// library and core, and it does no I/O. A part of a file that names no version decant can check
// comes back as skipped, with the reason, and never fails the parse.
package lockfile

import (
	"fmt"
	"slices"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// Format names the kind of file that a request uploads.
type Format string

const (
	// CycloneDX is a CycloneDX JSON SBOM, read by each component's package URL.
	CycloneDX Format = "cyclonedx"
	// PackageLock is npm's package-lock.json, versions 2 and 3.
	PackageLock Format = "package-lock"
	// Requirements is pip's requirements.txt, of which only == pins are checked.
	Requirements Format = "requirements"
)

// Formats lists every Format that Parse reads.
var Formats = []Format{CycloneDX, PackageLock, Requirements}

// Entry is one package version that a file names, with the name as the file writes it.
type Entry struct {
	// Where is where the file names it: a package-lock path such as node_modules/@jest/react-is-18,
	// "line N" of a requirements file, or a component's package URL.
	Where     string
	Ecosystem core.Ecosystem
	Name      string
	Version   string
}

// Skipped is a part of a file that names no version that decant can check, and why.
type Skipped struct {
	Where, Reason string
}

// A file may name at most MaxEntries package versions; Parse refuses a file that names more. A
// real lockfile names a few thousand: ci-load's names 2,494. Skipped keeps the first MaxSkipped
// parts that name no version, and File.SkippedOmitted counts the rest.
const (
	MaxEntries = 50_000
	MaxSkipped = 1_000
)

// File is what Parse reads from a file, in the file's order.
type File struct {
	Entries []Entry
	Skipped []Skipped
	// SkippedOmitted counts the skipped parts after the first MaxSkipped, which Skipped leaves out.
	SkippedOmitted int
}

// Parse reads b as format f. It fails only when b is not a file of that format at all, or names
// more than MaxEntries package versions.
func Parse(f Format, b []byte) (File, error) {
	switch f {
	case CycloneDX:
		return parseCycloneDX(b)
	case PackageLock:
		return parsePackageLock(b)
	case Requirements:
		return parseRequirements(b)
	}
	return File{}, fmt.Errorf("lockfile: format %q is not one of %s", f, FormatList())
}

// FormatList names every format, for messages.
func FormatList() string {
	names := make([]string, len(Formats))
	for i, f := range Formats {
		names[i] = string(f)
	}
	return strings.Join(names, ", ")
}

// Known reports whether Parse reads f.
func Known(f Format) bool { return slices.Contains(Formats, f) }

// skip keeps a skipped part, or counts it once Skipped holds MaxSkipped.
func (f *File) skip(where, format string, args ...any) {
	if len(f.Skipped) == MaxSkipped {
		f.SkippedOmitted++
		return
	}
	f.Skipped = append(f.Skipped, Skipped{Where: where, Reason: fmt.Sprintf(format, args...)})
}

// errTooManyEntries refuses a file that names more than MaxEntries versions.
var errTooManyEntries = fmt.Errorf("lockfile: the file names more than %d package versions, the most that a check reads", MaxEntries)

// add appends e, or fails once Entries holds MaxEntries.
func (f *File) add(e Entry) error {
	if len(f.Entries) == MaxEntries {
		return errTooManyEntries
	}
	f.Entries = append(f.Entries, e)
	return nil
}

// SPDX-License-Identifier: AGPL-3.0-or-later

package composer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const (
	// maxExpandedFields caps the cumulative field spans materialized while expanding a p2
	// document, accommodating large packages like aws/aws-sdk-php (~51k fields) while
	// rejecting quadratic minified expansion bombs.
	maxExpandedFields = 1 << 20
	maxUniqueKeys     = 1 << 16
)

type rawSpan struct {
	start uint32
	end   uint32
}

type topMember struct {
	quotedProp []byte
	raw        []byte
}

type keyDef struct {
	name       string
	quotedProp []byte // pre-encoded `json.Marshal(name) + ":"`
}

// fieldSpan is a pointer-free reference to one field's key ID and raw JSON value span in body.
type fieldSpan struct {
	keyID uint16
	_     uint16
	start uint32
	end   uint32
}

type distExtraField struct {
	quotedProp []byte
	raw        []byte
}

type versionDist struct {
	present       bool
	hasType       bool
	hasRef        bool
	hasShasum     bool
	sourceOK      bool
	integrityOK   bool
	distTypeValid bool
	url           string
	mappedURL     string
	sourcePath    string
	distType      string
	reference     string
	refSeg        string
	shasum        string
	integrity     core.Integrity
	extra         []distExtraField
}

type expandedVersion struct {
	version       string
	fieldOff      uint32
	fieldLen      uint32
	distIdx       int32 // -1 when no dist object is present
	isMetapackage bool
	keepDist      bool
}

type expandedDoc struct {
	body        []byte
	isMinified  bool
	topMembers  []topMember
	pkgKey      string
	keys        []keyDef
	sourceKeyID int
	distKeyID   int
	fieldArena  []fieldSpan
	dists       []versionDist
	versions    []expandedVersion
}

// p2Versions holds the indexed versions and shared zero-pointer field arena of a p2 document.
type p2Versions struct {
	body        []byte
	keys        []keyDef
	sourceKeyID int
	distKeyID   int
	distPrefix  string
	fieldArena  []fieldSpan
	dists       []versionDist
	items       []expandedVersion
}

type p2Index struct {
	pkgName    string
	vendor     string
	pkg        string
	isMinified bool
	topMembers []topMember
	pkgKey     string
	versions   *p2Versions
	versionRef []core.VersionRef
}

// Index reads and expands a Composer 2 p2/<vendor>/<package>.json document.
// Non-metapackage versions without a valid, allowed dist archive URL are omitted.
// Metapackage versions are always kept; their dist is kept only if its archive URL is allowed.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	if req.Kind != adapter.Metadata && req.Kind != adapter.Artifact {
		return nil, fmt.Errorf("composer: no index for request kind %d", req.Kind)
	}
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, fmt.Errorf("composer: read %s: %w", req.Upstream.Path, err)
	}
	ed, err := expandP2(doc.Body, req.Package.Name)
	if err != nil {
		return nil, fmt.Errorf("composer: %s: %w", req.Upstream.Path, err)
	}
	vendor, pkg, _ := strings.Cut(req.Package.Name, "/")
	checker, hasChecker := src.(adapter.ArtifactSourceChecker)

	// Map GitHub API archive URLs in one batched string builder so mappedURL allocates once.
	if len(ed.dists) > 0 {
		var mb strings.Builder
		var mappedSpans []rawSpan
		for i := range ed.dists {
			d := &ed.dists[i]
			if !d.present || d.url == "" {
				continue
			}
			if owner, repo, legacy, ref, ok := splitGitHubDistURL(d.url); ok {
				if mappedSpans == nil {
					mappedSpans = make([]rawSpan, len(ed.dists))
					perEntry := len("https://codeload.github.com///legacy.tar.gz/") + len(owner) + len(repo) + len(ref)
					grow := len(doc.Body)
					if perEntry <= grow/len(ed.dists) {
						grow = len(ed.dists) * perEntry
					}
					mb.Grow(grow)
				}
				start := uint32(mb.Len())
				mb.WriteString("https://codeload.github.com/")
				mb.WriteString(owner)
				mb.WriteByte('/')
				mb.WriteString(repo)
				mb.WriteByte('/')
				mb.WriteString(legacy)
				mb.WriteByte('/')
				mb.WriteString(ref)
				mappedSpans[i] = rawSpan{start: start, end: uint32(mb.Len())}
			} else {
				d.mappedURL = mapGitHubDistURLSlow(d.url)
			}
		}
		if mappedSpans != nil {
			pool := mb.String()
			for i, sp := range mappedSpans {
				if sp.end > sp.start {
					ed.dists[i].mappedURL = pool[sp.start:sp.end]
				}
			}
		}

		for i := range ed.dists {
			d := &ed.dists[i]
			if !d.present {
				continue
			}
			if hasChecker {
				d.sourcePath, d.sourceOK = checker.ArtifactSource(d.mappedURL)
			} else {
				d.sourcePath, d.sourceOK = fallbackArtifactSource(d.mappedURL)
			}
			d.integrity, d.integrityOK = parseDistIntegrity(d.shasum)
			distType := strings.ToLower(d.distType)
			if distType == "" {
				distType = inferDistType(d.mappedURL)
			}
			if validDistType(distType) {
				d.distType = distType
				d.distTypeValid = true
				d.refSeg = deriveRefSegment(d.reference, d.mappedURL)
			}
		}
	}

	kept := ed.versions[:0]
	versionRef := make([]core.VersionRef, 0, len(ed.versions))
	seenVersion := make(map[string]struct{}, len(ed.versions))

	for i := range ed.versions {
		v := ed.versions[i]
		if v.version == "" {
			continue
		}
		var distUsable bool
		if v.distIdx >= 0 {
			d := &ed.dists[v.distIdx]
			distUsable = d.present && d.url != "" && d.sourceOK && d.integrityOK && d.distTypeValid && validVersionSegment(v.version)
		}
		if !v.isMetapackage && !distUsable {
			continue
		}
		v.keepDist = distUsable
		kept = append(kept, v)
		if _, dup := seenVersion[v.version]; !dup {
			seenVersion[v.version] = struct{}{}
			versionRef = append(versionRef, core.VersionRef{Version: v.version})
		}
	}

	return &p2Index{
		pkgName:    req.Package.Name,
		vendor:     vendor,
		pkg:        pkg,
		isMinified: ed.isMinified,
		topMembers: ed.topMembers,
		pkgKey:     ed.pkgKey,
		versions: &p2Versions{
			body:        ed.body,
			keys:        ed.keys,
			sourceKeyID: ed.sourceKeyID,
			distKeyID:   ed.distKeyID,
			distPrefix:  "dist/" + vendor + "/" + pkg + "/",
			fieldArena:  ed.fieldArena,
			dists:       ed.dists,
			items:       kept,
		},
		versionRef: versionRef,
	}, nil
}

func (x *p2Index) Versions() []core.VersionRef {
	return x.versionRef
}

func (x *p2Index) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	vs := x.versions
	rest, ok := strings.CutPrefix(string(key), vs.distPrefix)
	if !ok {
		return adapter.Located{}, false
	}
	ver, file, ok := strings.Cut(rest, "/")
	if !ok || ver == "" {
		return adapter.Located{}, false
	}
	dot := strings.LastIndexByte(file, '.')
	if dot <= 0 || dot+1 >= len(file) {
		return adapter.Located{}, false
	}
	refSeg := file[:dot]
	distType := file[dot+1:]

	var found adapter.Located
	hasFound := false
	for i := range vs.items {
		v := &vs.items[i]
		if !v.keepDist || v.version != ver {
			continue
		}
		d := &vs.dists[v.distIdx]
		if d.refSeg != refSeg || d.distType != distType {
			continue
		}
		loc := adapter.Located{
			Version:   core.VersionRef{Version: v.version},
			Source:    core.UpstreamRef{Path: d.sourcePath},
			Integrity: d.integrity,
		}
		if hasFound {
			if found.Version != loc.Version ||
				found.Source.Path != loc.Source.Path ||
				found.Integrity.Algorithm != loc.Integrity.Algorithm ||
				!bytes.Equal(found.Integrity.Digest, loc.Integrity.Digest) {
				return adapter.Located{}, false
			}
		} else {
			found = loc
			hasFound = true
		}
	}
	return found, hasFound
}

func (x *p2Index) Render(view adapter.View) (core.Response, error) {
	if view.Base == nil {
		return core.Response{}, errors.New("composer: Render called without Base URL")
	}
	basePrefix := view.Base.String()
	if !strings.HasSuffix(basePrefix, "/") {
		basePrefix += "/"
	}
	body := renderP2Fused(x.topMembers, x.pkgKey, x.isMinified, x.versions, view, basePrefix)
	return core.Response{
		Status: 200,
		Header: headerJSON,
		Body:   body,
	}, nil
}

// renderP2Fused fuses Filter, Rewrite, and Minify into a single allocation for the rendered
// JSON body (using stack bitsets up to 4,096 versions) with byte-identical output to the
// three-stage pipeline.
func renderP2Fused(topMembers []topMember, pkgKey string, isMinified bool, vs *p2Versions, view adapter.View, basePrefix string) []byte {
	n := len(vs.items)
	var keepStack, distStack [64]uint64
	var keepBits, distBits []uint64
	words := (n + 63) >> 6
	if words <= len(keepStack) {
		keepBits = keepStack[:words]
		distBits = distStack[:words]
	} else {
		keepBits = make([]uint64, words)
		distBits = make([]uint64, words)
	}

	keptCount := 0
	for i := range n {
		v := &vs.items[i]
		if view.Withheld != nil && view.Withheld(core.VersionRef{Version: v.version}) {
			continue
		}
		keepDist := v.keepDist
		if view.ArtifactSource != nil && keepDist {
			mappedURL := vs.dists[v.distIdx].mappedURL
			allowed := isUnderBase(mappedURL, basePrefix)
			if !allowed {
				_, allowed = view.ArtifactSource(mappedURL)
			}
			if !allowed {
				if !v.isMetapackage {
					continue
				}
				keepDist = false
			}
		}
		w := i >> 6
		bit := uint64(1) << (uint(i) & 63)
		keepBits[w] |= bit
		if keepDist {
			distBits[w] |= bit
		}
		keptCount++
	}

	out := makeP2OutputBuf(topMembers, pkgKey, vs, keptCount)
	out = appendP2Header(out, topMembers, pkgKey)
	if keptCount == 0 {
		return append(out, `]}}`...)
	}

	simpleBasePrefix := isSimpleJSONString(basePrefix) && isSimpleJSONString(vs.distPrefix)
	body := vs.body
	keys := vs.keys
	arena := vs.fieldArena
	sourceKeyID := vs.sourceKeyID
	distKeyID := vs.distKeyID

	var distScratchBuf [512]byte
	distScratch := distScratchBuf[:0]
	var prevDistVer string
	var prevDistStart, prevDistEnd int
	hasPrevDist := false

	numKeys := len(keys)
	if isMinified && keptCount > 1 && numKeys <= 64 {
		var prevVal [64]rawSpan
		var orderBuf [2][64]uint16
		var prevOrderLen int
		var prevMask uint64
		curOrderIdx := 0
		emitted := 0

		for i := range n {
			w := i >> 6
			bit := uint64(1) << (uint(i) & 63)
			if keepBits[w]&bit == 0 {
				continue
			}
			keepDist := distBits[w]&bit != 0
			v := &vs.items[i]
			fs := arena[v.fieldOff : v.fieldOff+v.fieldLen]

			if emitted > 0 {
				out = append(out, ',')
			}
			out = append(out, '{')

			if emitted == 0 {
				firstField := true
				for _, f := range fs {
					kid := int(f.keyID)
					if kid == sourceKeyID {
						continue
					}
					if kid == distKeyID {
						if !keepDist {
							continue
						}
						if !firstField {
							out = append(out, ',')
						}
						firstField = false
						out = append(out, keys[kid].quotedProp...)
						prevDistStart = len(out)
						out = appendRewrittenDist(out, basePrefix, vs.distPrefix, simpleBasePrefix, v.version, &vs.dists[v.distIdx])
						prevDistEnd = len(out)
						prevDistVer = v.version
						hasPrevDist = true
						prevMask |= uint64(1) << f.keyID
						orderBuf[0][prevOrderLen] = f.keyID
						prevOrderLen++
						continue
					}
					if !firstField {
						out = append(out, ',')
					}
					firstField = false
					out = append(out, keys[kid].quotedProp...)
					out = append(out, body[f.start:f.end]...)
					prevVal[f.keyID] = rawSpan{start: f.start, end: f.end}
					prevMask |= uint64(1) << f.keyID
					orderBuf[0][prevOrderLen] = f.keyID
					prevOrderLen++
				}
				out = append(out, '}')
				emitted++
				continue
			}

			firstField := true
			var curMask uint64
			curOrderIdx ^= 1
			curOrder := &orderBuf[curOrderIdx]
			curOrderLen := 0

			for _, f := range fs {
				kid := int(f.keyID)
				if kid == sourceKeyID {
					continue
				}
				if kid == distKeyID {
					if !keepDist {
						continue
					}
					curMask |= uint64(1) << f.keyID
					curOrder[curOrderLen] = f.keyID
					curOrderLen++
					if !hasPrevDist || v.version != prevDistVer {
						// Different version guarantees a distinct rewritten dist.url: emit directly.
						if !firstField {
							out = append(out, ',')
						}
						firstField = false
						out = append(out, keys[kid].quotedProp...)
						prevDistStart = len(out)
						out = appendRewrittenDist(out, basePrefix, vs.distPrefix, simpleBasePrefix, v.version, &vs.dists[v.distIdx])
						prevDistEnd = len(out)
						prevDistVer = v.version
						hasPrevDist = true
					} else {
						distScratch = appendRewrittenDist(distScratch[:0], basePrefix, vs.distPrefix, simpleBasePrefix, v.version, &vs.dists[v.distIdx])
						if !bytes.Equal(out[prevDistStart:prevDistEnd], distScratch) {
							if !firstField {
								out = append(out, ',')
							}
							firstField = false
							out = append(out, keys[kid].quotedProp...)
							prevDistStart = len(out)
							out = append(out, distScratch...)
							prevDistEnd = len(out)
						}
					}
					continue
				}
				curMask |= uint64(1) << f.keyID
				curOrder[curOrderLen] = f.keyID
				curOrderLen++
				old := prevVal[f.keyID]
				changed := old.end == 0 ||
					((old.start != f.start || old.end != f.end) &&
						(old.end-old.start != f.end-f.start || !bytes.Equal(body[old.start:old.end], body[f.start:f.end])))
				if changed {
					if !firstField {
						out = append(out, ',')
					}
					firstField = false
					out = append(out, keys[kid].quotedProp...)
					out = append(out, body[f.start:f.end]...)
					prevVal[f.keyID] = rawSpan{start: f.start, end: f.end}
				}
			}

			if prevMask&^curMask != 0 {
				prevOrder := &orderBuf[curOrderIdx^1]
				for j := range prevOrderLen {
					kid := prevOrder[j]
					if curMask&(uint64(1)<<kid) == 0 {
						if !firstField {
							out = append(out, ',')
						}
						firstField = false
						out = append(out, keys[kid].quotedProp...)
						out = append(out, `"__unset"`...)
						if int(kid) == distKeyID {
							hasPrevDist = false
						} else {
							prevVal[kid] = rawSpan{}
						}
					}
				}
			}
			out = append(out, '}')
			prevMask = curMask
			prevOrderLen = curOrderLen
			emitted++
		}
		return append(out, `]}}`...)
	}

	// Non-minified, single-version, or >64 unique keys fallback.
	var prevVal []rawSpan
	var prevOrder, curOrder []uint16
	var curGen []uint32
	var gen uint32
	if isMinified && keptCount > 1 {
		prevVal = make([]rawSpan, numKeys)
		prevOrder = make([]uint16, 0, numKeys)
		curOrder = make([]uint16, 0, numKeys)
		curGen = make([]uint32, numKeys)
	}
	emitted := 0
	for i := range n {
		w := i >> 6
		bit := uint64(1) << (uint(i) & 63)
		if keepBits[w]&bit == 0 {
			continue
		}
		keepDist := distBits[w]&bit != 0
		v := &vs.items[i]
		fs := arena[v.fieldOff : v.fieldOff+v.fieldLen]

		if emitted > 0 {
			out = append(out, ',')
		}
		out = append(out, '{')
		if !isMinified || emitted == 0 {
			firstField := true
			for _, f := range fs {
				kid := int(f.keyID)
				if kid == sourceKeyID {
					continue
				}
				if kid == distKeyID {
					if !keepDist {
						continue
					}
					if !firstField {
						out = append(out, ',')
					}
					firstField = false
					out = append(out, keys[kid].quotedProp...)
					prevDistStart = len(out)
					out = appendRewrittenDist(out, basePrefix, vs.distPrefix, simpleBasePrefix, v.version, &vs.dists[v.distIdx])
					prevDistEnd = len(out)
					if prevVal != nil {
						prevDistVer = v.version
						hasPrevDist = true
						prevOrder = append(prevOrder, f.keyID)
					}
					continue
				}
				if !firstField {
					out = append(out, ',')
				}
				firstField = false
				out = append(out, keys[kid].quotedProp...)
				out = append(out, body[f.start:f.end]...)
				if prevVal != nil {
					prevVal[f.keyID] = rawSpan{start: f.start, end: f.end}
					prevOrder = append(prevOrder, f.keyID)
				}
			}
			out = append(out, '}')
			emitted++
			continue
		}

		gen++
		firstField := true
		curOrder = curOrder[:0]
		for _, f := range fs {
			kid := int(f.keyID)
			if kid == sourceKeyID {
				continue
			}
			if kid == distKeyID {
				if !keepDist {
					continue
				}
				curGen[f.keyID] = gen
				curOrder = append(curOrder, f.keyID)
				if !hasPrevDist || v.version != prevDistVer {
					if !firstField {
						out = append(out, ',')
					}
					firstField = false
					out = append(out, keys[kid].quotedProp...)
					prevDistStart = len(out)
					out = appendRewrittenDist(out, basePrefix, vs.distPrefix, simpleBasePrefix, v.version, &vs.dists[v.distIdx])
					prevDistEnd = len(out)
					prevDistVer = v.version
					hasPrevDist = true
				} else {
					distScratch = appendRewrittenDist(distScratch[:0], basePrefix, vs.distPrefix, simpleBasePrefix, v.version, &vs.dists[v.distIdx])
					if !bytes.Equal(out[prevDistStart:prevDistEnd], distScratch) {
						if !firstField {
							out = append(out, ',')
						}
						firstField = false
						out = append(out, keys[kid].quotedProp...)
						prevDistStart = len(out)
						out = append(out, distScratch...)
						prevDistEnd = len(out)
					}
				}
				continue
			}
			curGen[f.keyID] = gen
			curOrder = append(curOrder, f.keyID)
			old := prevVal[f.keyID]
			changed := old.end == 0 ||
				((old.start != f.start || old.end != f.end) &&
					(old.end-old.start != f.end-f.start || !bytes.Equal(body[old.start:old.end], body[f.start:f.end])))
			if changed {
				if !firstField {
					out = append(out, ',')
				}
				firstField = false
				out = append(out, keys[kid].quotedProp...)
				out = append(out, body[f.start:f.end]...)
				prevVal[f.keyID] = rawSpan{start: f.start, end: f.end}
			}
		}
		for _, kid := range prevOrder {
			if curGen[kid] != gen {
				if !firstField {
					out = append(out, ',')
				}
				firstField = false
				out = append(out, keys[kid].quotedProp...)
				out = append(out, `"__unset"`...)
				if int(kid) == distKeyID {
					hasPrevDist = false
				} else {
					prevVal[kid] = rawSpan{}
				}
			}
		}
		out = append(out, '}')
		prevOrder, curOrder = curOrder, prevOrder
		emitted++
	}
	return append(out, `]}}`...)
}

func makeP2OutputBuf(topMembers []topMember, pkgKey string, vs *p2Versions, keptCount int) []byte {
	topBytes := 32 + len(pkgKey)
	for _, tm := range topMembers {
		topBytes += len(tm.quotedProp) + len(tm.raw) + 2
	}
	if keptCount == 0 || vs == nil || len(vs.items) == 0 {
		return make([]byte, 0, topBytes+16)
	}
	est := len(vs.body)*keptCount/len(vs.items) + topBytes + 256
	if keptCount < 4 && est < 2048 && len(vs.body) > 2048 {
		est = 2048 + topBytes
	}
	return make([]byte, 0, est)
}

func appendP2Header(out []byte, topMembers []topMember, pkgKey string) []byte {
	out = append(out, '{')
	for i, tm := range topMembers {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, tm.quotedProp...)
		out = append(out, tm.raw...)
	}
	if len(topMembers) > 0 {
		out = append(out, ',')
	}
	out = append(out, `"packages":{`...)
	out = appendJSONString(out, pkgKey)
	out = append(out, `:[`...)
	return out
}

// expandP2 parses a Composer 2 p2 JSON document and expands minified version entries
// (inheriting fields from the previous entry and deleting fields whose value is "__unset").
func expandP2(body []byte, pkgName string) (*expandedDoc, error) {
	sc := jsonScanner{b: body}
	if !sc.expectByte('{') {
		return nil, errors.New("p2 document is not a JSON object")
	}

	ed := &expandedDoc{
		body:        body,
		pkgKey:      pkgName,
		sourceKeyID: -1,
		distKeyID:   -1,
	}
	hasPackages := false
	parsedPackages := false
	var pkgStart, pkgEnd int
	var topSeenStack [16][]byte
	topSeen := topSeenStack[:0]
	var topSeenMap map[string]struct{}
	var unescBuf []byte

	if sc.peek() != '}' {
		for {
			ks, ke, kesc, err := sc.readString()
			if err != nil {
				return nil, errors.New("invalid key in p2 document")
			}
			kBytes, err := unquoteStringBytes(body, ks, ke, kesc, unescBuf)
			if err != nil {
				return nil, errors.New("invalid key in p2 document")
			}
			if kesc {
				unescBuf = kBytes
			}

			// Reject duplicate top-level keys.
			if topSeenMap != nil {
				if _, dup := topSeenMap[string(kBytes)]; dup {
					return nil, fmt.Errorf("duplicate key %q in p2 document", string(kBytes))
				}
				topSeenMap[string(kBytes)] = struct{}{}
			} else {
				for _, prev := range topSeen {
					if bytes.Equal(prev, kBytes) {
						return nil, fmt.Errorf("duplicate key %q in p2 document", string(kBytes))
					}
				}
				if len(topSeen) < len(topSeenStack) {
					if kesc {
						topSeen = append(topSeen, bytes.Clone(kBytes))
					} else {
						topSeen = append(topSeen, kBytes)
					}
				} else {
					topSeenMap = make(map[string]struct{}, len(topSeen)+8)
					for _, prev := range topSeen {
						topSeenMap[string(prev)] = struct{}{}
					}
					topSeenMap[string(kBytes)] = struct{}{}
				}
			}

			if !sc.expectByte(':') {
				return nil, errors.New("malformed p2 document")
			}

			if string(kBytes) == "packages" {
				hasPackages = true
				sc.skipWS()
				pkgStart = sc.pos
				if ed.isMinified {
					// Common Packagist layout: "minified":"composer/2.0" precedes "packages",
					// so stream-parse packages in a single pass with zero second scan.
					if err := parsePackagesMember(&sc, pkgName, ed); err != nil {
						return nil, err
					}
					parsedPackages = true
				} else {
					_, ve, err := sc.skipValue()
					if err != nil {
						return nil, fmt.Errorf("invalid value for \"packages\": %w", err)
					}
					pkgEnd = ve
				}
			} else {
				vs, ve, err := sc.skipValue()
				if err != nil {
					return nil, fmt.Errorf("invalid value for %q: %w", string(kBytes), err)
				}
				val := body[vs:ve]
				if string(kBytes) == "minified" && len(val) >= 2 && val[0] == '"' {
					if string(val) == `"composer/2.0"` {
						ed.isMinified = true
					} else if bytes.IndexByte(val, '\\') >= 0 {
						u, uerr := unquoteStringBytes(body, vs, ve, true, unescBuf)
						if uerr == nil {
							unescBuf = u
							if string(u) == "composer/2.0" {
								ed.isMinified = true
							}
						}
					}
				}
				qp := appendJSONStringBytes(make([]byte, 0, len(kBytes)+3), kBytes)
				qp = append(qp, ':')
				ed.topMembers = append(ed.topMembers, topMember{quotedProp: qp, raw: val})
			}

			p := sc.peek()
			if p == ',' {
				sc.pos++
				continue
			}
			if p == '}' {
				break
			}
			return nil, errors.New("malformed p2 document")
		}
	}
	sc.pos++ // consume '}'
	if !sc.eof() {
		return nil, errors.New("trailing data in p2 document")
	}
	if !hasPackages {
		return nil, errors.New("p2 document missing packages member")
	}
	if !parsedPackages {
		sub := jsonScanner{b: body[:pkgEnd], pos: pkgStart}
		if err := parsePackagesMember(&sub, pkgName, ed); err != nil {
			return nil, err
		}
	}
	return ed, nil
}

func parsePackagesMember(sc *jsonScanner, pkgName string, ed *expandedDoc) error {
	p := sc.peek()
	if p == 0 {
		return errors.New("empty packages member")
	}
	// PHP encodes an empty associative array as [].
	if p == '[' {
		sc.pos++
		if sc.peek() != ']' {
			return errors.New("packages array is not empty")
		}
		sc.pos++
		return nil
	}
	if p != '{' {
		return errors.New("packages must be a JSON object or empty array")
	}
	sc.pos++

	var seenStack [8][]byte
	seen := seenStack[:0]
	var seenMap map[string]struct{}
	var unescBuf []byte
	matchedPkg := false

	if sc.peek() != '}' {
		for {
			ks, ke, kesc, err := sc.readString()
			if err != nil {
				return errors.New("invalid package key in packages")
			}
			kBytes, err := unquoteStringBytes(sc.b, ks, ke, kesc, unescBuf)
			if err != nil {
				return errors.New("invalid package key in packages")
			}
			if kesc {
				unescBuf = kBytes
			}
			if seenMap != nil {
				if _, dup := seenMap[string(kBytes)]; dup {
					return errors.New("duplicate package key in packages")
				}
				seenMap[string(kBytes)] = struct{}{}
			} else {
				for _, prev := range seen {
					if bytes.Equal(prev, kBytes) {
						return errors.New("duplicate package key in packages")
					}
				}
				if len(seen) < len(seenStack) {
					if kesc {
						seen = append(seen, bytes.Clone(kBytes))
					} else {
						seen = append(seen, kBytes)
					}
				} else {
					seenMap = make(map[string]struct{}, len(seen)+8)
					for _, prev := range seen {
						seenMap[string(prev)] = struct{}{}
					}
					seenMap[string(kBytes)] = struct{}{}
				}
			}

			if !sc.expectByte(':') {
				return errJSONSyntax
			}

			if !strings.EqualFold(string(kBytes), pkgName) {
				if _, _, err := sc.skipValue(); err != nil {
					return err
				}
			} else {
				if matchedPkg {
					return fmt.Errorf("duplicate package key %q in packages", string(kBytes))
				}
				matchedPkg = true
				if string(kBytes) == pkgName {
					ed.pkgKey = pkgName
				} else {
					ed.pkgKey = string(kBytes)
				}
				if !sc.expectByte('[') {
					return fmt.Errorf("packages[%q] is not an array", ed.pkgKey)
				}
				if err := expandVersionArray(sc, ed); err != nil {
					return err
				}
			}

			nx := sc.peek()
			if nx == ',' {
				sc.pos++
				continue
			}
			if nx == '}' {
				break
			}
			return errJSONSyntax
		}
	}
	sc.pos++ // consume '}'
	return nil
}

var rawUnset = []byte(`"__unset"`)

func isUnsetSpan(b []byte, vs, ve int) bool {
	v := b[vs:ve]
	if bytes.Equal(v, rawUnset) {
		return true
	}
	if len(v) > 2 && v[0] == '"' && bytes.IndexByte(v, '\\') >= 0 {
		u, err := unquoteStringBytes(b, vs, ve, true, nil)
		return err == nil && string(u) == "__unset"
	}
	return false
}

type distStrSpans struct {
	url rawSpan
	ref rawSpan
	sha rawSpan
}

func expandVersionArray(sc *jsonScanner, ed *expandedDoc) error {
	body := sc.b
	estVersions := max(8, len(body)/640)
	if cap(ed.versions) == 0 {
		ed.versions = make([]expandedVersion, 0, estVersions)
		ed.fieldArena = make([]fieldSpan, 0, min(estVersions*20, maxExpandedFields))
		ed.dists = make([]versionDist, 0, estVersions)
	}

	keyMap := make(map[string]uint16, 32)
	for i, kd := range ed.keys {
		keyMap[kd.name] = uint16(i)
	}
	versionKeyID := -1
	typeKeyID := -1
	for i, kd := range ed.keys {
		switch kd.name {
		case "version":
			versionKeyID = i
		case "type":
			typeKeyID = i
		}
	}

	var curOrder []uint16
	var curVals []rawSpan
	var seenGen []uint32
	var objGen uint32

	var sb strings.Builder
	sb.Grow(max(256, len(body)*3/10))
	verSpans := make([]rawSpan, 0, estVersions)
	distSpans := make([]distStrSpans, 0, estVersions)
	verBase := len(ed.versions)
	distBase := len(ed.dists)

	var curVerSpan rawSpan
	curIsMeta := false
	curDistIdx := int32(-1)
	first := true
	var unescKey, unescVal []byte

	internKey := func(kBytes []byte) (uint16, error) {
		if id, ok := keyMap[string(kBytes)]; ok {
			return id, nil
		}
		if len(ed.keys) >= maxUniqueKeys {
			return 0, fmt.Errorf("p2 document exceeds maximum unique field keys (%d)", maxUniqueKeys)
		}
		id := uint16(len(ed.keys))
		name := string(kBytes)
		qp := appendJSONStringBytes(make([]byte, 0, len(kBytes)+3), kBytes)
		qp = append(qp, ':')
		ed.keys = append(ed.keys, keyDef{name: name, quotedProp: qp})
		keyMap[name] = id
		curVals = append(curVals, rawSpan{})
		switch name {
		case "version":
			versionKeyID = int(id)
		case "type":
			typeKeyID = int(id)
		case "dist":
			ed.distKeyID = int(id)
		case "source":
			ed.sourceKeyID = int(id)
		}
		return id, nil
	}

	if sc.peek() != ']' {
		for {
			if !sc.expectByte('{') {
				return errors.New("version entry is not a JSON object")
			}
			if !ed.isMinified || first {
				curOrder = curOrder[:0]
				clear(curVals)
				curVerSpan = rawSpan{}
				curIsMeta = false
				curDistIdx = -1
				first = false
			}

			var seenMask uint64
			objGen++

			if sc.peek() != '}' {
				for {
					ks, ke, kesc, err := sc.readString()
					if err != nil {
						return errors.New("invalid field key in version entry")
					}
					kBytes, err := unquoteStringBytes(body, ks, ke, kesc, unescKey)
					if err != nil {
						return errors.New("invalid field key in version entry")
					}
					if kesc {
						unescKey = kBytes
					}
					id, err := internKey(kBytes)
					if err != nil {
						return err
					}
					if id < 64 {
						bit := uint64(1) << id
						if seenMask&bit != 0 {
							return fmt.Errorf("duplicate field key %q in version entry", ed.keys[id].name)
						}
						seenMask |= bit
					} else {
						if len(seenGen) <= int(id) {
							ng := make([]uint32, int(id)+16)
							copy(ng, seenGen)
							seenGen = ng
						}
						if seenGen[id] == objGen {
							return fmt.Errorf("duplicate field key %q in version entry", ed.keys[id].name)
						}
						seenGen[id] = objGen
					}

					if !sc.expectByte(':') {
						return errJSONSyntax
					}

					iid := int(id)
					// Check fast inline handling for known keys whose values we interpret.
					if iid == ed.distKeyID {
						sc.skipWS()
						vs := sc.pos
						if sc.pos >= len(body) {
							return errJSONSyntax
						}
						switch body[vs] {
						case '"':
							_, ve, vesc, err := sc.readString()
							if err != nil {
								return fmt.Errorf("invalid value for field \"dist\": %w", err)
							}
							vBytes, err := unquoteStringBytes(body, vs, ve, vesc, unescVal)
							if err != nil {
								return fmt.Errorf("invalid value for field \"dist\": %w", err)
							}
							if vesc {
								unescVal = vBytes
							}
							if ed.isMinified && string(vBytes) == "__unset" {
								curVals[id] = rawSpan{}
								curDistIdx = -1
							} else {
								return errors.New("invalid dist object: dist must be an object or null")
							}
						case 'n':
							_, ve, err := sc.skipValue()
							if err != nil {
								return fmt.Errorf("invalid value for field \"dist\": %w", err)
							}
							if curVals[id].end == 0 {
								curOrder = append(curOrder, id)
							}
							curVals[id] = rawSpan{start: uint32(vs), end: uint32(ve)}
							curDistIdx = -1
						case '{':
							d, ds, ve, err := parseDistInline(sc, &sb, &unescVal)
							if err != nil {
								return fmt.Errorf("invalid dist object: %w", err)
							}
							if curVals[id].end == 0 {
								curOrder = append(curOrder, id)
							}
							curVals[id] = rawSpan{start: uint32(vs), end: uint32(ve)}
							ed.dists = append(ed.dists, d)
							distSpans = append(distSpans, ds)
							curDistIdx = int32(len(ed.dists) - 1)
						default:
							return errors.New("invalid dist object: dist must be an object or null")
						}
					} else if iid == versionKeyID {
						sc.skipWS()
						vs := sc.pos
						if sc.pos >= len(body) {
							return errJSONSyntax
						}
						switch body[vs] {
						case '"':
							_, ve, vesc, err := sc.readString()
							if err != nil {
								return fmt.Errorf("invalid value for field \"version\": %w", err)
							}
							vBytes, err := unquoteStringBytes(body, vs, ve, vesc, unescVal)
							if err != nil {
								return fmt.Errorf("invalid value for field \"version\": %w", err)
							}
							if vesc {
								unescVal = vBytes
							}
							if ed.isMinified && string(vBytes) == "__unset" {
								curVals[id] = rawSpan{}
								curVerSpan = rawSpan{}
							} else {
								if curVals[id].end == 0 {
									curOrder = append(curOrder, id)
								}
								curVals[id] = rawSpan{start: uint32(vs), end: uint32(ve)}
								start := uint32(sb.Len())
								sb.Write(vBytes)
								curVerSpan = rawSpan{start: start, end: uint32(sb.Len())}
							}
						case 'n':
							_, ve, err := sc.skipValue()
							if err != nil {
								return fmt.Errorf("invalid value for field \"version\": %w", err)
							}
							if curVals[id].end == 0 {
								curOrder = append(curOrder, id)
							}
							curVals[id] = rawSpan{start: uint32(vs), end: uint32(ve)}
							curVerSpan = rawSpan{}
						default:
							return errors.New("invalid version string")
						}
					} else if iid == typeKeyID {
						vs, ve, err := sc.skipValue()
						if err != nil {
							return fmt.Errorf("invalid value for field \"type\": %w", err)
						}
						if ed.isMinified && isUnsetSpan(body, vs, ve) {
							curVals[id] = rawSpan{}
							curIsMeta = false
						} else {
							if curVals[id].end == 0 {
								curOrder = append(curOrder, id)
							}
							curVals[id] = rawSpan{start: uint32(vs), end: uint32(ve)}
							val := body[vs:ve]
							if string(val) == `"metapackage"` {
								curIsMeta = true
							} else if len(val) > 2 && val[0] == '"' && bytes.IndexByte(val, '\\') >= 0 {
								u, uerr := unquoteStringBytes(body, vs, ve, true, unescVal)
								if uerr == nil {
									unescVal = u
									curIsMeta = string(u) == "metapackage"
								} else {
									curIsMeta = false
								}
							} else {
								curIsMeta = false
							}
						}
					} else {
						vs, ve, err := sc.skipValue()
						if err != nil {
							return fmt.Errorf("invalid value for field %q: %w", ed.keys[id].name, err)
						}
						if ed.isMinified && isUnsetSpan(body, vs, ve) {
							curVals[id] = rawSpan{}
						} else {
							if curVals[id].end == 0 {
								curOrder = append(curOrder, id)
							}
							curVals[id] = rawSpan{start: uint32(vs), end: uint32(ve)}
						}
					}

					nx := sc.peek()
					if nx == ',' {
						sc.pos++
						continue
					}
					if nx == '}' {
						break
					}
					return errJSONSyntax
				}
			}
			sc.pos++ // consume '}'

			if curVerSpan.end == curVerSpan.start {
				return errors.New("version entry missing version field")
			}

			if len(ed.fieldArena)+len(curOrder) > maxExpandedFields {
				active := 0
				for _, kid := range curOrder {
					if curVals[kid].end != 0 {
						active++
					}
				}
				if len(ed.fieldArena)+active > maxExpandedFields {
					return fmt.Errorf("p2 expansion exceeds maximum field count (%d)", maxExpandedFields)
				}
			}
			fieldOff := uint32(len(ed.fieldArena))
			keptOrder := curOrder[:0]
			for _, kid := range curOrder {
				sp := curVals[kid]
				if sp.end == 0 {
					continue
				}
				keptOrder = append(keptOrder, kid)
				ed.fieldArena = append(ed.fieldArena, fieldSpan{
					keyID: kid,
					start: sp.start,
					end:   sp.end,
				})
			}
			curOrder = keptOrder

			ed.versions = append(ed.versions, expandedVersion{
				fieldOff:      fieldOff,
				fieldLen:      uint32(len(ed.fieldArena)) - fieldOff,
				distIdx:       curDistIdx,
				isMetapackage: curIsMeta,
			})
			verSpans = append(verSpans, curVerSpan)

			nx := sc.peek()
			if nx == ',' {
				sc.pos++
				continue
			}
			if nx == ']' {
				break
			}
			return errJSONSyntax
		}
	}
	sc.pos++ // consume ']'

	// Materialize all version and dist strings from one contiguous backing string.
	pool := sb.String()
	for i, sp := range verSpans {
		ed.versions[verBase+i].version = pool[sp.start:sp.end]
	}
	for i, ds := range distSpans {
		d := &ed.dists[distBase+i]
		if ds.url.end > ds.url.start {
			d.url = pool[ds.url.start:ds.url.end]
		}
		if ds.ref.end > ds.ref.start {
			d.reference = pool[ds.ref.start:ds.ref.end]
		}
		if ds.sha.end > ds.sha.start {
			d.shasum = pool[ds.sha.start:ds.sha.end]
		}
	}
	return nil
}

// parseDistInline parses a dist JSON object starting at sc.b[sc.pos] == '{' without allocating
// a sub-decoder or calling encoding/json.
func parseDistInline(sc *jsonScanner, sb *strings.Builder, unescVal *[]byte) (versionDist, distStrSpans, int, error) {
	body := sc.b
	sc.pos++ // consume '{'
	d := versionDist{present: true}
	var ds distStrSpans
	var seenBits uint8
	const (
		seenURL uint8 = 1 << iota
		seenType
		seenRef
		seenShasum
		seenMirrors
	)
	var urlBytesRaw []byte
	var refBytesRaw []byte
	var refEscaped bool
	var unescKey []byte

	if sc.peek() != '}' {
		for {
			ks, ke, kesc, err := sc.readString()
			if err != nil {
				return versionDist{}, distStrSpans{}, 0, errors.New("invalid dist key")
			}
			kBytes, err := unquoteStringBytes(body, ks, ke, kesc, unescKey)
			if err != nil {
				return versionDist{}, distStrSpans{}, 0, errors.New("invalid dist key")
			}
			if kesc {
				unescKey = kBytes
			}
			if !sc.expectByte(':') {
				return versionDist{}, distStrSpans{}, 0, errJSONSyntax
			}

			switch string(kBytes) {
			case "url":
				if seenBits&seenURL != 0 {
					return versionDist{}, distStrSpans{}, 0, errors.New("duplicate dist.url")
				}
				seenBits |= seenURL
				p := sc.peek()
				if p == 'n' {
					if _, _, err := sc.skipValue(); err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
				} else if p == '"' {
					vs, ve, vesc, err := sc.readString()
					if err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
					vBytes, err := unquoteStringBytes(body, vs, ve, vesc, *unescVal)
					if err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
					if vesc {
						*unescVal = vBytes
					}
					if len(vBytes) > 0 {
						start := uint32(sb.Len())
						sb.Write(vBytes)
						ds.url = rawSpan{start: start, end: uint32(sb.Len())}
						if !vesc {
							urlBytesRaw = vBytes
						} else {
							urlBytesRaw = nil
						}
					}
				} else {
					return versionDist{}, distStrSpans{}, 0, errors.New("dist.url must be a string or null")
				}
			case "type":
				if seenBits&seenType != 0 {
					return versionDist{}, distStrSpans{}, 0, errors.New("duplicate dist.type")
				}
				seenBits |= seenType
				d.hasType = true
				p := sc.peek()
				if p == 'n' {
					if _, _, err := sc.skipValue(); err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
				} else if p == '"' {
					vs, ve, vesc, err := sc.readString()
					if err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
					vBytes, err := unquoteStringBytes(body, vs, ve, vesc, *unescVal)
					if err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
					if vesc {
						*unescVal = vBytes
					}
					switch string(vBytes) {
					case "zip":
						d.distType = "zip"
					case "tar":
						d.distType = "tar"
					case "":
						d.distType = ""
					default:
						d.distType = string(vBytes)
					}
				} else {
					return versionDist{}, distStrSpans{}, 0, errors.New("dist.type must be a string or null")
				}
			case "reference":
				if seenBits&seenRef != 0 {
					return versionDist{}, distStrSpans{}, 0, errors.New("duplicate dist.reference")
				}
				seenBits |= seenRef
				d.hasRef = true
				p := sc.peek()
				if p == 'n' {
					if _, _, err := sc.skipValue(); err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
				} else if p == '"' {
					vs, ve, vesc, err := sc.readString()
					if err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
					vBytes, err := unquoteStringBytes(body, vs, ve, vesc, *unescVal)
					if err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
					if vesc {
						*unescVal = vBytes
					}
					if len(vBytes) > 0 {
						if !vesc {
							refBytesRaw = vBytes
							refEscaped = false
						} else {
							start := uint32(sb.Len())
							sb.Write(vBytes)
							ds.ref = rawSpan{start: start, end: uint32(sb.Len())}
							refEscaped = true
						}
					}
				} else {
					return versionDist{}, distStrSpans{}, 0, errors.New("dist.reference must be a string or null")
				}
			case "shasum":
				if seenBits&seenShasum != 0 {
					return versionDist{}, distStrSpans{}, 0, errors.New("duplicate dist.shasum")
				}
				seenBits |= seenShasum
				d.hasShasum = true
				p := sc.peek()
				if p == 'n' {
					if _, _, err := sc.skipValue(); err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
				} else if p == '"' {
					vs, ve, vesc, err := sc.readString()
					if err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
					vBytes, err := unquoteStringBytes(body, vs, ve, vesc, *unescVal)
					if err != nil {
						return versionDist{}, distStrSpans{}, 0, err
					}
					if vesc {
						*unescVal = vBytes
					}
					if len(vBytes) > 0 {
						start := uint32(sb.Len())
						sb.Write(vBytes)
						ds.sha = rawSpan{start: start, end: uint32(sb.Len())}
					}
				} else {
					return versionDist{}, distStrSpans{}, 0, errors.New("dist.shasum must be a string or null")
				}
			case "mirrors":
				if seenBits&seenMirrors != 0 {
					return versionDist{}, distStrSpans{}, 0, errors.New("duplicate dist.mirrors")
				}
				seenBits |= seenMirrors
				if _, _, err := sc.skipValue(); err != nil {
					return versionDist{}, distStrSpans{}, 0, err
				}
			default:
				qp := appendJSONStringBytes(make([]byte, 0, len(kBytes)+3), kBytes)
				qp = append(qp, ':')
				for _, ex := range d.extra {
					if bytes.Equal(ex.quotedProp, qp) {
						return versionDist{}, distStrSpans{}, 0, errors.New("duplicate dist field")
					}
				}
				vs, ve, err := sc.skipValue()
				if err != nil {
					return versionDist{}, distStrSpans{}, 0, err
				}
				d.extra = append(d.extra, distExtraField{quotedProp: qp, raw: body[vs:ve]})
			}

			nx := sc.peek()
			if nx == ',' {
				sc.pos++
				continue
			}
			if nx == '}' {
				break
			}
			return versionDist{}, distStrSpans{}, 0, errJSONSyntax
		}
	}
	sc.pos++ // consume '}'
	endPos := sc.pos

	// If reference wasn't already written and is a suffix of url (common GitHub dist URLs),
	// reuse the suffix span inside sb without copying it again.
	if !refEscaped && len(refBytesRaw) > 0 {
		if len(urlBytesRaw) >= len(refBytesRaw) && bytes.Equal(urlBytesRaw[len(urlBytesRaw)-len(refBytesRaw):], refBytesRaw) {
			ds.ref = rawSpan{
				start: ds.url.end - uint32(len(refBytesRaw)),
				end:   ds.url.end,
			}
		} else {
			start := uint32(sb.Len())
			sb.Write(refBytesRaw)
			ds.ref = rawSpan{start: start, end: uint32(sb.Len())}
		}
	}
	return d, ds, endPos, nil
}

func isUnderBase(raw, basePrefix string) bool {
	if basePrefix == "" || !strings.HasPrefix(raw, basePrefix) {
		return false
	}
	_, ok := fallbackArtifactSource(raw)
	return ok
}

func isPathUnreserved(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '~') {
			return false
		}
	}
	return true
}

func appendRewrittenDist(dst []byte, basePrefix, distPrefix string, simplePrefix bool, ver string, d *versionDist) []byte {
	escVer := ver
	verSimple := isPathUnreserved(ver)
	if !verSimple {
		escVer = url.PathEscape(ver)
		verSimple = isSimpleJSONString(escVer)
	}
	escRef := d.refSeg
	refSimple := strings.IndexByte(escRef, '+') < 0
	if !refSimple {
		escRef = url.PathEscape(escRef)
		refSimple = isSimpleJSONString(escRef)
	}
	// distType is guaranteed validDistType (a-z0-9-), refSeg is validRefSegment (no JSON escapes).
	dst = append(dst, `{"url":`...)
	if simplePrefix && verSimple && refSimple {
		dst = append(dst, '"')
		dst = append(dst, basePrefix...)
		dst = append(dst, distPrefix...)
		dst = append(dst, escVer...)
		dst = append(dst, '/')
		dst = append(dst, escRef...)
		dst = append(dst, '.')
		dst = append(dst, d.distType...)
		dst = append(dst, '"')
	} else {
		dst = appendJSONString(dst, basePrefix+distPrefix+escVer+"/"+escRef+"."+d.distType)
	}
	dst = append(dst, `,"type":"`...)
	dst = append(dst, d.distType...)
	dst = append(dst, '"')
	if d.hasRef {
		dst = append(dst, `,"reference":`...)
		if d.reference == d.refSeg {
			dst = append(dst, '"')
			dst = append(dst, d.reference...)
			dst = append(dst, '"')
		} else {
			dst = appendJSONString(dst, d.reference)
		}
	}
	if d.hasShasum {
		dst = append(dst, `,"shasum":"`...)
		dst = append(dst, d.shasum...)
		dst = append(dst, '"')
	}
	for _, ex := range d.extra {
		dst = append(dst, ',')
		dst = append(dst, ex.quotedProp...)
		dst = append(dst, ex.raw...)
	}
	dst = append(dst, '}')
	return dst
}

// splitGitHubDistURL parses standard unescaped GitHub zipball/tarball API URLs with zero
// allocations. Returns ok=false for non-matching URLs or URLs containing percent-escapes or
// unusual characters (which fall back to mapGitHubDistURLSlow).
func splitGitHubDistURL(raw string) (owner, repo, legacy, ref string, ok bool) {
	const prefixLen = len("https://api.github.com/repos/")
	if len(raw) <= prefixLen {
		return "", "", "", "", false
	}
	if !strings.EqualFold(raw[:8], "https://") || !strings.EqualFold(raw[8:22], "api.github.com") || raw[22:prefixLen] != "/repos/" {
		return "", "", "", "", false
	}
	rest := raw[prefixLen:]
	for i := range len(rest) {
		c := rest[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '/' || c == '-' || c == '_' || c == '.' || c == '~' || c == '+') {
			return "", "", "", "", false
		}
	}
	// Validate every segment in rest is non-empty and not "." or "..", and extract first 3 + remainder.
	i1 := strings.IndexByte(rest, '/')
	if i1 <= 0 {
		return "", "", "", "", false
	}
	owner = rest[:i1]
	if owner == "." || owner == ".." {
		return "", "", "", "", false
	}
	rem := rest[i1+1:]
	i2 := strings.IndexByte(rem, '/')
	if i2 <= 0 {
		return "", "", "", "", false
	}
	repo = rem[:i2]
	if repo == "." || repo == ".." {
		return "", "", "", "", false
	}
	rem = rem[i2+1:]
	i3 := strings.IndexByte(rem, '/')
	if i3 <= 0 {
		return "", "", "", "", false
	}
	switch rem[:i3] {
	case "zipball":
		legacy = "legacy.zip"
	case "tarball":
		legacy = "legacy.tar.gz"
	default:
		return "", "", "", "", false
	}
	ref = rem[i3+1:]
	if ref == "" {
		return "", "", "", "", false
	}
	segStart := 0
	for i := range len(ref) {
		if ref[i] == '/' {
			seg := ref[segStart:i]
			if seg == "" || seg == "." || seg == ".." {
				return "", "", "", "", false
			}
			segStart = i + 1
		}
	}
	lastSeg := ref[segStart:]
	if lastSeg == "" || lastSeg == "." || lastSeg == ".." {
		return "", "", "", "", false
	}
	return owner, repo, legacy, ref, true
}

// MapGitHubDistURL rewrites GitHub API archive URLs to direct codeload.github.com URLs:
//   - https://api.github.com/repos/<owner>/<repo>/zipball/<ref> -> https://codeload.github.com/<owner>/<repo>/legacy.zip/<ref>
//   - https://api.github.com/repos/<owner>/<repo>/tarball/<ref> -> https://codeload.github.com/<owner>/<repo>/legacy.tar.gz/<ref>
//
// URLs with queries, fragments, user info, dot segments, or other shapes are returned unchanged.
func MapGitHubDistURL(raw string) string {
	if owner, repo, legacy, ref, ok := splitGitHubDistURL(raw); ok {
		return "https://codeload.github.com/" + owner + "/" + repo + "/" + legacy + "/" + ref
	}
	return mapGitHubDistURLSlow(raw)
}

func mapGitHubDistURLSlow(raw string) string {
	// Fast reject URLs that cannot possibly have https://api.github.com/ host.
	if len(raw) < len("https://api.github.com/") || !strings.EqualFold(raw[:8], "https://") ||
		!strings.EqualFold(raw[8:22], "api.github.com") || raw[22] != '/' {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "api.github.com") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return raw
	}
	rest, ok := strings.CutPrefix(u.EscapedPath(), "/repos/")
	if !ok {
		return raw
	}
	parts := strings.SplitN(rest, "/", 4)
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" || parts[3] == "" {
		return raw
	}
	for seg := range strings.SplitSeq(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return raw
		}
	}
	var legacy string
	switch parts[2] {
	case "zipball":
		legacy = "legacy.zip"
	case "tarball":
		legacy = "legacy.tar.gz"
	default:
		return raw
	}
	return "https://codeload.github.com/" + parts[0] + "/" + parts[1] + "/" + legacy + "/" + parts[3]
}

// fallbackArtifactSource validates URL syntax when MetadataSource does not implement
// adapter.ArtifactSourceChecker (such as adaptertest.Source in conformance tests).
func fallbackArtifactSource(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	// Zero-allocation fast path for canonical http(s)://host/path URLs without escapes or query/fragment.
	var rest string
	switch {
	case strings.HasPrefix(raw, "https://"):
		rest = raw[8:]
	case strings.HasPrefix(raw, "http://"):
		rest = raw[7:]
	default:
		return fallbackArtifactSourceSlow(raw)
	}
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return fallbackArtifactSourceSlow(raw)
	}
	host := rest[:slash]
	for i := range len(host) {
		c := host[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == ':') {
			return fallbackArtifactSourceSlow(raw)
		}
	}
	p := rest[slash:]
	segStart := 1
	for i := 1; i < len(p); i++ {
		c := p[i]
		if c == '/' {
			seg := p[segStart:i]
			if seg == "." || seg == ".." {
				return "", false
			}
			segStart = i + 1
			continue
		}
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '~' || c == '+') {
			return fallbackArtifactSourceSlow(raw)
		}
	}
	lastSeg := p[segStart:]
	if lastSeg == "." || lastSeg == ".." {
		return "", false
	}
	return raw, true
}

func fallbackArtifactSourceSlow(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(raw, "#") || u.Path == "" {
		return "", false
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	return u.String(), true
}

func parseDistIntegrity(shasum string) (core.Integrity, bool) {
	if shasum == "" {
		return core.Integrity{Algorithm: core.LocalSHA256}, true
	}
	if len(shasum) != 40 {
		return core.Integrity{}, false
	}
	sum, err := hex.DecodeString(shasum)
	if err != nil || len(sum) != 20 {
		return core.Integrity{}, false
	}
	return core.Integrity{Algorithm: core.SHA1, Digest: sum}, true
}

func inferDistType(rawURL string) string {
	lower := strings.ToLower(rawURL)
	switch {
	case strings.HasSuffix(lower, ".zip") || strings.Contains(lower, "/legacy.zip/"):
		return "zip"
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") || strings.Contains(lower, "/legacy.tar.gz/"):
		return "tar"
	case strings.HasSuffix(lower, ".tar"):
		return "tar"
	default:
		return ""
	}
}

func deriveRefSegment(reference, mappedURL string) string {
	if validRefSegment(reference) {
		return reference
	}
	sum := sha256.Sum256([]byte(reference + "\x00" + mappedURL))
	return "ref-" + hex.EncodeToString(sum[:8])
}

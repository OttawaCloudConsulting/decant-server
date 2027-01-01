// SPDX-License-Identifier: AGPL-3.0-or-later

// Package gateway is the request pipeline for package traffic and the enforcement point. It
// identifies the caller before it reads any package data, decides every version a document
// lists, and records what it withheld before it sends a byte.
package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
)

// RequestIDHeader carries the request ID on every response, so a developer can quote it.
const RequestIDHeader = "X-Request-Id"

// writeChunk and writeTimeout bound how long a response waits for its reader. send gives each
// chunk of writeChunk bytes writeTimeout to reach the socket, so a reader slower than 1 MiB in
// 30 s, about 35 KB/s, is dropped. That is far below any link a package manager is used on, and it
// bounds how long a stalled or trickling reader holds a rendered document of up to 128 MiB or an
// open blob: a reader that reads nothing is dropped 30 s after its socket buffers fill. The
// server has no WriteTimeout, which would cut off a long download however fast it went.
var (
	writeChunk   int64 = 1 << 20
	writeTimeout       = 30 * time.Second
)

// requestID is a UUIDv7 written as 32 hex digits. npm 11.7.0 prints any hyphenated UUID in an
// error message as "***", which would hide the ID from the developer who needs to quote it.
func requestID() string {
	u := uuid.NewV7()
	var dst [32]byte
	hex.Encode(dst[:], u[:])
	return string(dst[:])
}

// Repo binds a repository to its adapter. Its traffic is served under /<ID>/.
type Repo struct {
	ID      core.RepoID
	Adapter adapter.Adapter
}

// Decider evaluates either one package or a batch against one policy snapshot, or a name whose
// versions are not known.
type Decider interface {
	DecideName(q policy.Query) (core.PackageDecisions, bool)
	Decide(ctx context.Context, q policy.Query) (core.PackageDecisions, error)
	DecideMany(ctx context.Context, qs []policy.Query) ([]core.PackageDecisions, error)
}

type gateway struct {
	registry    *registry
	publicURL   string
	gatewayURL  *url.URL
	repoBaseURL map[core.RepoID]*url.URL
	repoBaseStr map[core.RepoID]string
	repoUpStr   map[core.RepoID]string
	repos       map[core.RepoID]adapter.Adapter
	ids         identity.Identifier
	eng         Decider
	cache       *cache.Cache
	rec         audit.Recorder
	limits      *ratelimit.Limiter
	log         *slog.Logger
	// rechecks bounds artifact path step 6: revalidating metadata that lacks the requested file.
	rechecks     rechecks
	charts       chartAnalyses
	indexes      indexCache
	passThroughs passThroughCache
}

// New returns the handler for package traffic. A request for /<repo>/<path> is parsed by the
// repository's adapter, identified, and then served by kind: metadata by request path 4a,
// artifacts by 4b, and advisory queries and repository documents as section 3.3 says.
// limits, unless nil, limits metadata, artifact and advisory query requests. Every request
// writes one access log line with its request ID.
// Package links use gatewayURL, or the request's scheme and host when nil.
// Refusal details link to the console at publicURL.
func New(repos []Repo, ids identity.Identifier, eng Decider, c *cache.Cache, rec audit.Recorder, limits *ratelimit.Limiter, publicURL string, gatewayURL *url.URL) *gateway {
	g := &gateway{publicURL: strings.TrimRight(publicURL, "/"), gatewayURL: gatewayURL,
		repos: map[core.RepoID]adapter.Adapter{}, repoUpStr: make(map[core.RepoID]string, len(repos)),
		ids: ids, eng: eng, cache: c, rec: rec, limits: limits, log: slog.Default(),
		rechecks: rechecks{last: map[string]time.Time{}, running: map[string]chan struct{}{}}}
	if gatewayURL != nil {
		g.repoBaseURL = make(map[core.RepoID]*url.URL, len(repos))
		g.repoBaseStr = make(map[core.RepoID]string, len(repos))
	}
	for _, r := range repos {
		g.repos[r.ID] = r.Adapter
		if gatewayURL != nil {
			u := gatewayURL.JoinPath(string(r.ID) + "/")
			g.repoBaseURL[r.ID] = u
			g.repoBaseStr[r.ID] = u.String()
		}
		if c != nil {
			if up := c.Upstream(r.ID); up != nil {
				g.repoUpStr[r.ID] = up.String()
			}
		}
	}
	return g
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := requestID()
	h := w.Header()
	h[RequestIDHeader] = []string{id}
	browserSafe(h)
	requests.Add(1)
	logInfo := g.log.Enabled(r.Context(), slog.LevelInfo)
	var start time.Time
	if logInfo {
		start = time.Now()
	}
	lw := &logged{ResponseWriter: w}
	g.serve(lw, r, id)
	if logInfo {
		g.log.LogAttrs(r.Context(), slog.LevelInfo, "gateway request",
			slog.String("request_id", id),
			slog.String("method", r.Method),
			slog.String("path", r.URL.EscapedPath()),
			slog.Int("status", lw.status),
			slog.Int64("bytes", lw.bytes),
			slog.Float64("ms", float64(time.Since(start).Microseconds())/1000))
	}
}

func (g *gateway) serve(w http.ResponseWriter, r *http.Request, id string) {
	if g.registry != nil && len(g.registry.repos) > 0 && strings.HasPrefix(r.URL.Path, "/v2/") {
		g.serveRegistry(w, r, id)
		return
	}
	repo, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	a := g.repos[core.RepoID(repo)]
	var catalog *chartCatalog
	if g.registry != nil {
		catalog = g.registry.helmIndexes[core.RepoID(repo)]
	}
	var req adapter.Request
	switch {
	case catalog != nil:
		var ok bool
		if req, ok = chartRequest(r, rest); !ok {
			g.reply(w, id, http.StatusNotFound, "not found")
			return
		}
	case a != nil && rest != "":
		var err error
		var query url.Values
		if r.URL.RawQuery != "" {
			query = r.URL.Query()
		}
		req, err = a.Parse(core.Inbound{Method: r.Method, Path: rest, Query: query, Header: r.Header})
		if err != nil {
			g.reply(w, id, http.StatusNotFound, "not found")
			return
		}
	default:
		g.reply(w, id, http.StatusNotFound, "no repository serves this path")
		return
	}
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	// An adapter answers a missing Authorization header and one it cannot read alike, with
	// "none". identity must be able to tell them apart, so the second is "invalid".
	cred := req.Credential
	if cred.Scheme == "none" && len(r.Header["Authorization"]) > 0 {
		cred = core.PresentedCredential{Scheme: "invalid"}
	}
	forwarded := r.Header["X-Forwarded-For"]
	consumer, err := g.ids.Identify(r.Context(), cred, peer, forwarded, core.RepoID(repo))
	switch {
	case errors.Is(err, identity.ErrUnauthenticated):
		if catalog != nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="decant"`)
			g.reply(w, id, http.StatusUnauthorized, "authentication required")
		} else {
			write(w, a.Challenge(req))
		}
		return
	case errors.Is(err, identity.ErrForbidden):
		g.reply(w, id, http.StatusForbidden, "this token may not use repository "+repo)
		return
	case err != nil:
		g.fail(w, r, id, http.StatusServiceUnavailable, "identity unavailable", err)
		return
	}
	if g.limits != nil && (req.Kind == adapter.Metadata || req.Kind == adapter.Artifact || req.Kind == adapter.AdvisoryQuery || req.Kind == adapter.PassThrough) {
		key := consumer.ID
		if consumer.Kind == core.ConsumerAnonymous {
			// Every anonymous client shares one ID, so its source bucket alone limits it.
			key = ""
		}
		if res := g.limits.Allow(key, consumer.Source, time.Now()); !res.OK() {
			g.limited(w, id, res)
			return
		}
	}

	c := &call{id: id, repo: core.RepoID(repo), a: a, req: req, consumer: consumer, cred: cred, peer: peer, forwarded: forwarded}
	if catalog != nil {
		g.serveChart(w, r, c, catalog)
		return
	}
	if (req.Kind == adapter.Metadata || req.Kind == adapter.PassThrough && req.Package.Name != "") && g.refuseName(w, r, c) {
		return
	}
	switch req.Kind {
	case adapter.Metadata:
		g.metadata(w, r, c)
	case adapter.Artifact:
		g.artifact(w, r, c)
	case adapter.Plumbing:
		g.plumbing(w, r, c)
	case adapter.AdvisoryFeed:
		g.feed(w, r, c)
	case adapter.AdvisoryQuery:
		g.advisoryQuery(w, r, c)
	case adapter.PassThrough:
		g.passThrough(w, r, c)
	default:
		g.reply(w, id, http.StatusNotFound, "not found")
	}
}

// call is one identified request.
type call struct {
	id       string
	repo     core.RepoID
	a        adapter.Adapter
	req      adapter.Request
	consumer core.Consumer
	// cred, peer and forwarded identified consumer, so a chart can ask whether the same caller
	// may pull from an image repository.
	cred      core.PresentedCredential
	peer      netip.AddrPort
	forwarded []string
}

// limited answers a request that res refused. It writes no audit event, because it decides
// nothing about a package.
func (g *gateway) limited(w http.ResponseWriter, id string, res ratelimit.Result) {
	if res.ConsumerEmpty {
		limitedConsumer.Add(1)
	}
	if res.SourceEmpty {
		limitedSource.Add(1)
	}
	secs := max(1, (res.RetryAfter+time.Second-1)/time.Second)
	w.Header().Set("Retry-After", strconv.FormatInt(int64(secs), 10))
	g.reply(w, id, http.StatusTooManyRequests, "too many requests from this consumer; retry later")
}

// fail logs err and answers with msg, which must not reveal err.
func (g *gateway) fail(w http.ResponseWriter, r *http.Request, id string, status int, msg string, err error) {
	if r.Context().Err() == nil {
		g.log.Error("gateway: request failed", "request_id", id, "method", r.Method, "path", r.URL.Path, "status", status, "err", err)
	}
	g.reply(w, id, status, msg)
}

// reply answers with a JSON body whose "error" field ends with the request ID. npm prints that
// field on its error line.
func (g *gateway) reply(w http.ResponseWriter, id string, status int, msg string) {
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{"decant: " + msg + " (request ID " + id + ")"})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(append(body, '\n'))
}

// write sends an adapter's response as it is.
func write(w http.ResponseWriter, resp core.Response) {
	for k, vs := range resp.Header {
		w.Header()[http.CanonicalHeaderKey(k)] = vs
	}
	w.WriteHeader(resp.Status)
	sendBytes(w, resp.Body)
}

// sendBytes writes body to w in chunks of writeChunk bytes under the same writeTimeout
// discipline as send, avoiding io.CopyN's 32 KiB scratch buffer and small-chunk writes.
func sendBytes(w http.ResponseWriter, body []byte) (int64, error) {
	rc := http.NewResponseController(w)
	var n int64
	chunk := int(writeChunk)
	if chunk <= 0 {
		chunk = 1 << 20
	}
	for len(body) > 0 {
		if err := rc.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return n, err
		}
		part := body
		if len(part) > chunk {
			part = part[:chunk]
		}
		m, err := w.Write(part)
		n += int64(m)
		if err != nil {
			return n, err
		}
		body = body[m:]
	}
	return n, nil
}

const (
	smallSendBufSize = 16 << 10
	sendBufSize      = 32 << 10
	largeSendBufSize = 256 << 10
)

var smallSendBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, smallSendBufSize)
		return &b
	},
}

var sendBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, sendBufSize)
		return &b
	},
}

var largeSendBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, largeSendBufSize)
		return &b
	},
}

// send copies body to w in chunks of writeChunk bytes, and gives each chunk writeTimeout to be
// written, so a reader that keeps reading is never cut off and one that stops is. When a deadline
// passes, the write fails, the request's context is cancelled, and net/http closes the connection
// once the handler returns. send does not flush: net/http writes what is left once the handler
// has returned, under the last deadline, and then clears the deadline, so the next request on a
// kept-alive connection starts without one. A response small enough for net/http's buffer
// therefore reaches its client only after the request is logged and counted. A ResponseWriter
// that cannot set deadlines, such as httptest.ResponseRecorder, is written without them.
func send(w http.ResponseWriter, body io.Reader) (int64, error) {
	return sendSized(w, body, -1)
}

func sendSized(w http.ResponseWriter, body io.Reader, sizeHint int64) (int64, error) {
	rc := http.NewResponseController(w)
	chunk := writeChunk
	if chunk <= 0 {
		chunk = 1 << 20
	}
	var rf io.ReaderFrom
	var logW *logged
	if l, ok := w.(*logged); ok {
		logW = l
		rf, _ = l.ResponseWriter.(io.ReaderFrom)
	} else {
		rf, _ = w.(io.ReaderFrom)
	}
	if rf != nil {
		if logW != nil && logW.status == 0 {
			logW.status = http.StatusOK
			browserSafe(logW.Header())
		}
		var lr io.LimitedReader
		var n int64
		for {
			if err := rc.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return n, err
			}
			lr.R = body
			lr.N = chunk
			m, err := rf.ReadFrom(&lr)
			n += m
			if logW != nil {
				logW.bytes += m
			}
			if err != nil {
				return n, err
			}
			if lr.N > 0 {
				return n, nil
			}
		}
	}

	pool := &sendBufPool
	if sizeHint >= 0 && sizeHint <= smallSendBufSize {
		pool = &smallSendBufPool
	} else if sizeHint > sendBufSize {
		pool = &largeSendBufPool
	}
	bufPtr := pool.Get().(*[]byte)
	defer pool.Put(bufPtr)
	buf := *bufPtr
	var n int64
	for {
		if err := rc.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return n, err
		}
		rem := chunk
		for rem > 0 {
			p := buf
			if int64(len(p)) > rem {
				p = p[:rem]
			}
			nr, rerr := body.Read(p)
			if nr > 0 {
				nw, werr := w.Write(p[:nr])
				n += int64(nw)
				rem -= int64(nw)
				if werr != nil {
					return n, werr
				}
				if nw != nr {
					return n, io.ErrShortWrite
				}
			}
			if rerr == io.EOF {
				return n, nil
			}
			if rerr != nil {
				return n, rerr
			}
		}
	}
}

var (
	headerNosniff       = []string{"nosniff"}
	headerCSP           = []string{"default-src 'none'; sandbox"}
	headerAcceptBytes   = []string{"bytes"}
	headerCachePrivate  = []string{"private, no-cache"}
	headerVaryAuthAcc   = []string{"Authorization, Accept"}
	headerVaryAuth      = []string{"Authorization"}
	headerCTOctetStream = []string{"application/octet-stream"}
	headerCTTextPlain   = []string{"text/plain; charset=utf-8"}
)

// browserSafe sets the headers that stop a browser from running anything the gateway serves:
// upstream documents are served on decant's origin as they came, and one may hold a script.
// Package managers, docker and helm ignore both.
func browserSafe(h http.Header) {
	if v := h["X-Content-Type-Options"]; len(v) != 1 || v[0] != "nosniff" {
		h["X-Content-Type-Options"] = headerNosniff
	}
	if v := h["Content-Security-Policy"]; len(v) != 1 || v[0] != "default-src 'none'; sandbox" {
		h["Content-Security-Policy"] = headerCSP
	}
}

// logged keeps a response's status and body size for the access log. It sets browserSafe's
// headers again as the header is written, so no handler can have replaced them.
type logged struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (l *logged) WriteHeader(code int) {
	if l.status == 0 {
		l.status = code
		browserSafe(l.Header())
	}
	l.ResponseWriter.WriteHeader(code)
}

func (l *logged) Write(b []byte) (int, error) {
	if l.status == 0 {
		l.status = http.StatusOK
		browserSafe(l.Header())
	}
	n, err := l.ResponseWriter.Write(b)
	l.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the connection, for send's write deadlines.
func (l *logged) Unwrap() http.ResponseWriter { return l.ResponseWriter }

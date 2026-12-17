// SPDX-License-Identifier: AGPL-3.0-or-later

// Package upstream is the handler behind cmd/fakeupstream, a stand-in npm registry for tests,
// live checks and benchmarks. It proxies to a real registry or serves files from a directory,
// logs every request as one JSON line, and can corrupt named files.
package upstream

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	// Proxy is the registry to forward to. Exactly one of Proxy and Dir is set.
	Proxy *url.URL
	// Dir holds the documents to serve, in the layout that Record writes.
	Dir string
	// Record, with Proxy, saves the body of every 200 answer to a GET under this directory.
	Record string
	// Corrupt names files, by the last segment of their path, whose body is served with the
	// middle byte flipped. Status and length do not change.
	Corrupt []string
	// MaxUpstream caps concurrent requests to Proxy. Zero means 8.
	MaxUpstream int
	// Log receives one JSON LogEntry per request.
	Log io.Writer
}

type LogEntry struct {
	Time            time.Time `json:"time"`
	Method          string    `json:"method"`
	Path            string    `json:"path"`
	Accept          string    `json:"accept,omitempty"`
	IfNoneMatch     string    `json:"if_none_match,omitempty"`
	IfModifiedSince string    `json:"if_modified_since,omitempty"`
	Status          int       `json:"status"`
	Bytes           int64     `json:"bytes"`
	Corrupted       bool      `json:"corrupted,omitempty"`
	Millis          float64   `json:"ms"`
}

type variant struct{ accept, suffix, contentType string }

// variants are the documents that a request selects by its Accept header. The first whose
// accept value the header contains wins. File adds its suffix to the file name, and the file is
// served with its Content-Type. When that file is missing, the file without the suffix is served.
var variants = []variant{
	{"application/vnd.npm.install-v1+json", ".abbreviated", "application/vnd.npm.install-v1+json"},
	{"application/vnd.pypi.simple.v1+json", ".pep691", "application/vnd.pypi.simple.v1+json"},
}

// fileTypes gives the Content-Type of a request whose path ends with suffix. It takes precedence
// over variants. Any other file is served as application/json.
var fileTypes = []struct{ suffix, contentType string }{
	{".tgz", "application/octet-stream"},
	{".whl", "application/octet-stream"},
	{".tar.gz", "application/octet-stream"},
	{".zip", "application/octet-stream"},
	{".metadata", "application/octet-stream"},
	{".jar", "application/java-archive"},
	{".pom", "text/xml"},
	{".xml", "text/xml"},
	{".sha1", "text/plain"},
	{".nupkg", "application/octet-stream"},
}

// File is where Dir and Record keep the answer to r: the request path, escaped into one file
// name, with the suffix of the variant that r asks for appended.
func File(dir string, r *http.Request) string {
	name := url.PathEscape(strings.TrimPrefix(r.URL.Path, "/"))
	if v, ok := variantOf(r); ok {
		name += v.suffix
	}
	return filepath.Join(dir, name)
}

func variantOf(r *http.Request) (variant, bool) {
	accept := r.Header.Get("Accept")
	for _, v := range variants {
		if strings.Contains(accept, v.accept) {
			return v, true
		}
	}
	return variant{}, false
}

func contentType(r *http.Request, name string) string {
	for _, t := range fileTypes {
		if strings.HasSuffix(r.URL.Path, t.suffix) {
			return t.contentType
		}
	}
	for _, v := range variants {
		if strings.HasSuffix(name, v.suffix) {
			return v.contentType
		}
	}
	return "application/json"
}

func New(cfg Config) (http.Handler, error) {
	if (cfg.Proxy == nil) == (cfg.Dir == "") {
		return nil, errors.New("upstream: set exactly one of Proxy and Dir")
	}
	if cfg.Record != "" && cfg.Proxy == nil {
		return nil, errors.New("upstream: Record needs Proxy")
	}
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	s := &server{cfg: cfg, log: json.NewEncoder(cfg.Log), etags: map[string]etag{}}
	if cfg.Proxy == nil {
		s.serve = s.serveFile
		return s, nil
	}
	if cfg.Record != "" {
		if err := os.MkdirAll(cfg.Record, 0o755); err != nil {
			return nil, err
		}
	}
	slots := cfg.MaxUpstream
	if slots == 0 {
		slots = 8
	}
	s.serve = (&httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(cfg.Proxy)
			for _, h := range []string{"Accept-Encoding", "Authorization", "Cookie"} {
				pr.Out.Header.Del(h)
			}
		},
		Transport:      limited{rt: http.DefaultTransport, slots: make(chan struct{}, slots)},
		ModifyResponse: s.modify,
	}).ServeHTTP
	return s, nil
}

type server struct {
	cfg   Config
	serve http.HandlerFunc
	logMu sync.Mutex
	log   *json.Encoder
	etMu  sync.Mutex
	etags map[string]etag
}

type etag struct {
	size int64
	mod  time.Time
	tag  string
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	s.serve(rec, r)
	e := LogEntry{
		Time:            start.UTC(),
		Method:          r.Method,
		Path:            r.URL.EscapedPath(),
		Accept:          r.Header.Get("Accept"),
		IfNoneMatch:     r.Header.Get("If-None-Match"),
		IfModifiedSince: r.Header.Get("If-Modified-Since"),
		Status:          rec.status,
		Bytes:           rec.bytes,
		Corrupted:       s.corrupt(r) && rec.status == http.StatusOK,
		Millis:          float64(time.Since(start).Microseconds()) / 1000,
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	s.log.Encode(e)
}

func (s *server) corrupt(r *http.Request) bool {
	return slices.Contains(s.cfg.Corrupt, path.Base(r.URL.Path))
}

func (s *server) serveFile(w http.ResponseWriter, r *http.Request) {
	name := File(s.cfg.Dir, r)
	f, err := os.Open(name)
	if v, ok := variantOf(r); ok && errors.Is(err, os.ErrNotExist) {
		name = strings.TrimSuffix(name, v.suffix)
		f, err = os.Open(name)
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tag, err := s.etag(name, f, fi)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var content io.ReadSeeker = f
	if s.corrupt(r) {
		b, err := io.ReadAll(f)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		content = bytes.NewReader(flip(b))
	}
	w.Header().Set("Content-Type", contentType(r, name))
	w.Header().Set("ETag", tag)
	http.ServeContent(w, r, "", fi.ModTime(), content)
}

// etag is a strong tag from the file's SHA-256, remembered until the file's size or time changes.
func (s *server) etag(name string, f *os.File, fi os.FileInfo) (string, error) {
	s.etMu.Lock()
	e, ok := s.etags[name]
	s.etMu.Unlock()
	if ok && e.size == fi.Size() && e.mod.Equal(fi.ModTime()) {
		return e.tag, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	e = etag{size: fi.Size(), mod: fi.ModTime(), tag: `"` + hex.EncodeToString(h.Sum(nil)[:16]) + `"`}
	s.etMu.Lock()
	s.etags[name] = e
	s.etMu.Unlock()
	return e.tag, nil
}

func (s *server) modify(resp *http.Response) error {
	r := resp.Request
	if resp.StatusCode != http.StatusOK || r.Method != http.MethodGet {
		return nil
	}
	if s.cfg.Record != "" {
		tmp, err := os.CreateTemp(s.cfg.Record, ".record-")
		if err != nil {
			return err
		}
		resp.Body = &recording{ReadCloser: resp.Body, f: tmp, final: File(s.cfg.Record, r)}
	}
	if s.corrupt(r) {
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		resp.Body = io.NopCloser(bytes.NewReader(flip(b)))
		resp.ContentLength = int64(len(b))
		resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	}
	return nil
}

func flip(b []byte) []byte {
	if len(b) > 0 {
		b[len(b)/2] ^= 0xff
	}
	return b
}

// recording copies a body to a temporary file as it is read, and renames the file into place
// only if the whole body was read.
type recording struct {
	io.ReadCloser
	f     *os.File
	final string
	err   error
	eof   bool
}

func (r *recording) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 && r.err == nil {
		_, r.err = r.f.Write(p[:n])
	}
	r.eof = r.eof || err == io.EOF
	return n, err
}

func (r *recording) Close() error {
	err := r.ReadCloser.Close()
	r.err = errors.Join(r.err, r.f.Close())
	if r.eof && r.err == nil {
		r.err = os.Rename(r.f.Name(), r.final)
	}
	if !r.eof || r.err != nil {
		os.Remove(r.f.Name())
		return errors.Join(err, fmt.Errorf("upstream: record %s: incomplete or failed: %v", r.final, r.err))
	}
	return err
}

// limited holds one of a fixed number of slots from each request until its body is closed.
type limited struct {
	rt    http.RoundTripper
	slots chan struct{}
}

func (l limited) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case l.slots <- struct{}{}:
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	resp, err := l.rt.RoundTrip(req)
	if err != nil {
		<-l.slots
		return nil, err
	}
	resp.Body = &release{ReadCloser: resp.Body, slots: l.slots}
	return resp, nil
}

type release struct {
	io.ReadCloser
	slots chan struct{}
	once  sync.Once
}

func (r *release) Close() error {
	err := r.ReadCloser.Close()
	r.once.Do(func() { <-r.slots })
	return err
}

type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(p []byte) (int, error) {
	n, err := r.ResponseWriter.Write(p)
	r.bytes += int64(n)
	return n, err
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type registryClient struct {
	base  http.RoundTripper
	roots []*url.URL
}

func registryTransport(base http.RoundTripper, origins []*url.URL) http.RoundTripper {
	if len(origins) == 0 {
		return base
	}
	t := &registryClient{base: base}
	for _, u := range origins {
		root := u.Clone()
		if root.Path == "" {
			root.Path = "/"
		}
		t.roots = append(t.roots, root.JoinPath("v2/"))
	}
	return t
}

func (t *registryClient) RoundTrip(r *http.Request) (*http.Response, error) {
	for _, root := range t.roots {
		if r.Method != http.MethodGet || root.Scheme != r.URL.Scheme || root.Host != r.URL.Host {
			continue
		}
		rest, ok := strings.CutPrefix(r.URL.EscapedPath(), root.EscapedPath())
		if !ok {
			continue
		}
		last := strings.LastIndexByte(rest, '/')
		if last < 1 || last == len(rest)-1 {
			continue
		}
		index := strings.LastIndexByte(rest[:last], '/')
		if index > 0 {
			kind := rest[index+1 : last]
			if kind == "manifests" || kind == "blobs" {
				return t.fetch(r, rest[:index], kind == "blobs")
			}
		}
	}
	return t.base.RoundTrip(r)
}

const hubRegistry = "registry-1.docker.io"

func (t *registryClient) fetch(r *http.Request, image string, blob bool) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Host = req.URL.Host
	req.URL.User = nil
	req.Header = make(http.Header)
	for _, key := range []string{"User-Agent", "Accept", "If-None-Match", "If-Modified-Since"} {
		for _, value := range r.Header.Values(key) {
			req.Header.Add(key, value)
		}
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	hub := req.URL.Scheme == "https" && req.URL.Host == hubRegistry
	if resp.StatusCode == http.StatusUnauthorized {
		endpoint, ok := tokenEndpoint(req.URL, resp.Header.Get("WWW-Authenticate"), image, hub)
		if !ok {
			return resp, nil
		}
		resp.Body.Close()
		token, err := t.token(req, endpoint)
		if err != nil {
			return nil, err
		}
		retry := req.Clone(req.Context())
		retry.Header.Set("Authorization", "Bearer "+token)
		resp, err = t.base.RoundTrip(retry)
		if err != nil {
			return nil, err
		}
	}
	if !hub || !blob || (resp.StatusCode != http.StatusTemporaryRedirect && resp.StatusCode != http.StatusFound) {
		return resp, nil
	}
	cdn, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || cdn.Scheme != "https" || cdn.Host != "production.cloudfront.docker.com" || cdn.User != nil {
		return resp, nil
	}
	resp.Body.Close()
	download := req.Clone(req.Context())
	download.URL, download.Host = cdn, cdn.Host
	return t.base.RoundTrip(download)
}

func tokenEndpoint(registry *url.URL, challenge, image string, hub bool) (*url.URL, bool) {
	scheme, params, ok := strings.Cut(challenge, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, false
	}
	fields := make(map[string]string)
	for param := range strings.SplitSeq(params, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(param), "=")
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		_, duplicate := fields[key]
		if !ok || duplicate || len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' || strings.ContainsAny(value[1:len(value)-1], "\"\\") {
			return nil, false
		}
		fields[key] = value[1 : len(value)-1]
	}
	realm, err := url.Parse(fields["realm"])
	if err != nil || realm.User != nil || realm.Fragment != "" || realm.RawQuery != "" {
		return nil, false
	}
	if hub {
		if realm.String() != "https://auth.docker.io/token" || fields["service"] != "registry.docker.io" {
			return nil, false
		}
	} else if realm.Host != registry.Host || realm.Scheme != registry.Scheme {
		return nil, false
	}
	scope := "repository:" + image + ":pull"
	if fields["scope"] != scope {
		return nil, false
	}
	realm.RawQuery = url.Values{"service": {fields["service"]}, "scope": {scope}}.Encode()
	return realm, true
}

func (t *registryClient) token(req *http.Request, endpoint *url.URL) (string, error) {
	r, err := http.NewRequestWithContext(req.Context(), http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("registry token endpoint returned %d", resp.StatusCode)
	}
	var doc struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc); err != nil {
		return "", fmt.Errorf("registry token response: %w", err)
	}
	if doc.Token == "" {
		doc.Token = doc.AccessToken
	}
	if doc.Token == "" {
		return "", errors.New("empty registry token")
	}
	return doc.Token, nil
}

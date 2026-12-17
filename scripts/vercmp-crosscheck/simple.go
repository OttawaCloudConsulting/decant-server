// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const (
	simpleIndex  = "https://pypi.org/simple/"
	simpleAccept = "application/vnd.pypi.simple.v1+json"
)

func recordSimplePages(dir string, names []string) (map[string][]string, map[string]int, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	versions := map[string][]string{}
	statuses := map[string]int{}
	var mu sync.Mutex
	var errs []error
	work := make(chan string)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for name := range work {
				vs, status, err := simplePage(client, dir, name)
				mu.Lock()
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", name, err))
				} else {
					versions[name], statuses[name] = vs, status
				}
				mu.Unlock()
			}
		})
	}
	for _, n := range dedupe(names) {
		work <- n
	}
	close(work)
	wg.Wait()
	return versions, statuses, errors.Join(errs...)
}

func simplePage(client *http.Client, dir, name string) ([]string, int, error) {
	base := filepath.Join(dir, core.PyPI.NormalizeName(name))
	if b, err := os.ReadFile(base + ".status"); err == nil {
		status, err := strconv.Atoi(strings.TrimSpace(string(b)))
		return nil, status, err
	}
	b, err := os.ReadFile(base + ".json")
	if errors.Is(err, os.ErrNotExist) {
		var status int
		if b, status, err = fetchSimple(client, name); err != nil {
			return nil, 0, err
		}
		if status != http.StatusOK {
			return nil, status, os.WriteFile(base+".status", []byte(strconv.Itoa(status)+"\n"), 0o644)
		}
		err = os.WriteFile(base+".json", b, 0o644)
	}
	if err != nil {
		return nil, 0, err
	}
	vs, err := simpleVersions(b)
	return vs, http.StatusOK, err
}

func simpleVersions(b []byte) ([]string, error) {
	var doc struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	slices.Sort(doc.Versions)
	return doc.Versions, nil
}

func fetchSimple(client *http.Client, name string) ([]byte, int, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequest(http.MethodGet, simpleIndex+core.PyPI.NormalizeName(name)+"/", nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Accept", simpleAccept)
		resp, err := client.Do(req)
		if err == nil {
			var b []byte
			b, err = io.ReadAll(resp.Body)
			resp.Body.Close()
			retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
			if err == nil && !retry {
				return b, resp.StatusCode, nil
			}
			if err == nil {
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
		}
		if attempt == 4 {
			return nil, 0, err
		}
		time.Sleep(time.Duration(1<<attempt) * time.Second)
	}
}

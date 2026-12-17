// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktop && production

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/webkittest"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func TestDesktopFileUpload(t *testing.T) {
	for _, tc := range []struct{ format, name, content, version string }{
		{"requirements", "requirements.txt", "idna==3.10\n", "idna@3.10"},
		{"package-lock", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/pad":{"version":"1.0.0"}}}`, "pad@1.0.0"},
		{"cyclonedx", "sbom.json", `{"bomFormat":"CycloneDX","components":[{"purl":"pkg:pypi/idna@3.10"}]}`, "idna@3.10"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, tc.name)
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0])
			cmd.WaitDelay = time.Second
			cmd.Env = append(os.Environ(), "HOME="+dir, "DECANT_TEST_FILE="+path, "DECANT_TEST_FORMAT="+tc.format)
			out, err := cmd.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("Rendered: "+tc.version+"\n")) {
				t.Fatalf("WebKit upload: %v (context: %v)\n%s", err, ctx.Err(), out)
			}
		})
	}
}

// Wails needs the process main thread. Run each picker in a disposable process
// so a stuck WebKit process or a native dialog cannot block the test suite.
func TestMain(m *testing.M) {
	path := os.Getenv("DECANT_TEST_FILE")
	if path == "" {
		os.Exit(m.Run())
	}
	if !webkittest.InstallPicker() {
		log.Fatal("Wails file picker unavailable")
	}
	want, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := desktopConfig(filepath.Dir(path), desktopPort)
	if err != nil {
		log.Fatal(err)
	}
	cfg.Listen.Gateway = "127.0.0.1:0"
	feeds := httptest.NewServer(http.NotFoundHandler())
	cfg.OSV.BaseURL = feeds.URL
	format := os.Getenv("DECANT_TEST_FORMAT")
	err = run(context.Background(), cfg, "", func(site http.Handler) error {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/check":
				body, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(body, want) || r.URL.Query().Get("format") != format {
					log.Fatalf("received %s: %q, want %q (read error: %v)", r.URL, body, want, err)
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			case "/test-result":
				fmt.Println("Rendered:", r.URL.Query().Get("report"))
				os.Exit(0)
			}
			site.ServeHTTP(w, r)
		})
		return wails.Run(&options.App{
			StartHidden: true,
			AssetServer: &assetserver.Options{Handler: handler},
			OnDomReady: func(ctx context.Context) {
				// Each native evaluation can activate the picker. Wait for the
				// asynchronous navigation and repository lookup before clicking.
				go func() {
					for range time.Tick(100 * time.Millisecond) {
						runtime.WindowExecJS(ctx, fmt.Sprintf(driveCheck, format))
					}
				}()
			},
		})
	})
	log.Fatalf("window closed before displaying results: %v", err)
}

const driveCheck = `(() => {
  if (location.pathname !== '/check') return document.querySelector('a[href="/check"]')?.click()
  const form = document.querySelector('#check-file')
  if (!form) return
  const file = form.elements.file
  if (!file.onchange) {
    form.elements.format.value = %q
    file.onchange = () => form.requestSubmit()
    file.click()
    return
  }
  const status = document.querySelector('#check-status')
  if (!status.querySelector('[role=alert]') && !status.textContent.startsWith('Checked ')) return
  const rows = [...document.querySelectorAll('#rows tbody tr')]
  const report = rows.map(row => [...row.querySelectorAll('th code, td:first-of-type code')]
    .map(code => code.textContent).join('@')).join(',') || status.textContent
  fetch('/test-result?' + new URLSearchParams({report}))
})()`

// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDesktopQuitDrainsRequests(t *testing.T) {
	for _, transport := range []string{"window", "gateway"} {
		t.Run(transport, func(t *testing.T) {
			addr := freeAddr(t)
			entered, exited := make(chan struct{}), make(chan struct{})
			var late http.Handler
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/late" {
					t.Error("accepted a request after shutdown")
					return
				}
				close(entered)
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
					t.Error("request not cancelled on quit")
				}
				close(exited)
			})
			err := runWindow(addr, handler, handler, func(site http.Handler) error {
				late = site
				if transport == "window" {
					go site.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/v1/cache/purge", nil))
				} else {
					go func() {
						if resp, err := http.Get("http://" + addr + "/slow"); err == nil {
							resp.Body.Close()
						}
					}()
				}
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("request did not start")
				}
				return nil
			})
			if err != nil {
				t.Error(err)
			}
			select {
			case <-exited:
			default:
				t.Error("returned before handler exited")
				<-exited
			}
			rec := httptest.NewRecorder()
			late.ServeHTTP(rec, httptest.NewRequest("GET", "/late", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("late response: %d", rec.Code)
			}
		})
	}
}

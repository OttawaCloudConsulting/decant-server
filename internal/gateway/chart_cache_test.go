// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	chart "github.com/OttawaCloudConsulting/decant-server/internal/findings/helm"
)

func emptyChart() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("")), nil }

// countRuns makes a's analysis return c and err, and counts its runs.
func countRuns(a *chartAnalyses, c chart.Coverage, err error) *atomic.Int64 {
	var runs atomic.Int64
	a.run = func(r io.Reader) (chart.Coverage, error) {
		runs.Add(1)
		if _, err := io.ReadAll(r); err != nil {
			return chart.Coverage{}, err
		}
		return c, err
	}
	return &runs
}

// TestChartAnalysesAreClonedOnEveryHit changes and appends to the slices of returned analyses.
// Callers append to Missing, so a hit that shared the cached slices would hand one request's
// additions to the next.
func TestChartAnalysesAreClonedOnEveryHit(t *testing.T) {
	var a chartAnalyses
	// Spare capacity, as slices.Sorted may leave, lets an append write into the cached array.
	images, missing := make([]string, 1, 8), make([]string, 1, 8)
	images[0], missing[0] = "busybox:1", "templates/a.yaml"
	runs := countRuns(&a, chart.Coverage{Name: "demo", Version: "1.0.0", Images: images, Missing: missing}, nil)
	ctx := t.Context()
	sum := [32]byte{1}

	first, err := a.analyze(ctx, sum, emptyChart)
	if err != nil {
		t.Fatal(err)
	}
	first.Images[0] = "changed"
	first.Missing = append(first.Missing, "appended by the first request")
	second, _ := a.analyze(ctx, sum, emptyChart)
	third, _ := a.analyze(ctx, sum, emptyChart)
	secondMissing := append(second.Missing, "appended by the second request")
	_ = append(third.Missing, "appended by the third request")

	if !slices.Equal(second.Images, []string{"busybox:1"}) || !slices.Equal(third.Images, []string{"busybox:1"}) {
		t.Errorf("Images after a caller changed its copy: %q, %q", second.Images, third.Images)
	}
	if !slices.Equal(second.Missing, []string{"templates/a.yaml"}) || !slices.Equal(third.Missing, []string{"templates/a.yaml"}) {
		t.Errorf("Missing after a caller appended to its copy: %q, %q", second.Missing, third.Missing)
	}
	if secondMissing[1] != "appended by the second request" {
		t.Errorf("another request's append overwrote this one's: %q", secondMissing)
	}
	if n := runs.Load(); n != 1 {
		t.Errorf("three analyses of one digest ran %d times, want 1", n)
	}
}

// TestChartAnalysisRunsOnceAtATime asks for one digest from many goroutines while its analysis
// is held. They must wait for it rather than each run their own.
func TestChartAnalysisRunsOnceAtATime(t *testing.T) {
	var a chartAnalyses
	release := make(chan struct{})
	var runs atomic.Int64
	a.run = func(io.Reader) (chart.Coverage, error) {
		runs.Add(1)
		<-release
		return chart.Coverage{Name: "demo", Images: []string{"busybox:1"}}, nil
	}
	var wg sync.WaitGroup
	results := make([]chart.Coverage, 16)
	for i := range results {
		wg.Go(func() {
			c, err := a.analyze(t.Context(), [32]byte{2}, emptyChart)
			if err != nil {
				t.Error(err)
			}
			results[i] = c
		})
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := runs.Load(); n != 1 {
		t.Errorf("16 concurrent analyses of one digest ran %d times, want 1", n)
	}
	for _, c := range results {
		if c.Name != "demo" || !slices.Equal(c.Images, []string{"busybox:1"}) {
			t.Errorf("a waiter got %+v", c)
		}
	}
}

// TestChartAnalysisKeepsOnlyErrorsOfTheBytes keeps an error Analyze found in the bytes, but not
// one from opening or reading them, which a later request may not meet.
func TestChartAnalysisKeepsOnlyErrorsOfTheBytes(t *testing.T) {
	ctx := t.Context()
	var a chartAnalyses
	invalid := errors.New("helm: missing Chart.yaml")
	runs := countRuns(&a, chart.Coverage{}, invalid)
	for range 2 {
		if _, err := a.analyze(ctx, [32]byte{3}, emptyChart); !errors.Is(err, invalid) {
			t.Fatalf("analysis of an invalid chart: %v, want %v", err, invalid)
		}
	}
	if n := runs.Load(); n != 1 {
		t.Errorf("an invalid chart was analysed %d times, want 1", n)
	}

	var b chartAnalyses
	runs = countRuns(&b, chart.Coverage{Name: "demo"}, nil)
	broken := errors.New("disk read failed")
	failing := func() (io.ReadCloser, error) { return io.NopCloser(iotest.ErrReader(broken)), nil }
	if _, err := b.analyze(ctx, [32]byte{4}, failing); !errors.Is(err, broken) {
		t.Fatalf("analysis with a failing read: %v, want %v", err, broken)
	}
	if c, err := b.analyze(ctx, [32]byte{4}, emptyChart); err != nil || c.Name != "demo" || runs.Load() != 2 {
		t.Errorf("after a failed read: %+v, %v after %d runs; want a fresh analysis", c, err, runs.Load())
	}
	unopened := errors.New("blob missing")
	if _, err := b.analyze(ctx, [32]byte{5}, func() (io.ReadCloser, error) { return nil, unopened }); !errors.Is(err, unopened) {
		t.Fatalf("analysis of a blob that does not open: %v, want %v", err, unopened)
	}
	if c, err := b.analyze(ctx, [32]byte{5}, emptyChart); err != nil || c.Name != "demo" {
		t.Errorf("after a failed open: %+v, %v; want a fresh analysis", c, err)
	}
}

// TestChartAnalysisWaiterLeavesWithItsContext checks that a request waiting on another's analysis
// stops waiting when its own context ends.
func TestChartAnalysisWaiterLeavesWithItsContext(t *testing.T) {
	var a chartAnalyses
	release := make(chan struct{})
	started := make(chan struct{})
	a.run = func(io.Reader) (chart.Coverage, error) {
		close(started)
		<-release
		return chart.Coverage{}, nil
	}
	defer close(release)
	go a.analyze(context.Background(), [32]byte{6}, emptyChart)
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.analyze(ctx, [32]byte{6}, emptyChart); !errors.Is(err, context.Canceled) {
		t.Errorf("a waiter whose context ended: %v, want context.Canceled", err)
	}
}

// TestChartAnalysesAreBounded fills the cache past its bound. The oldest analysis goes first.
func TestChartAnalysesAreBounded(t *testing.T) {
	var a chartAnalyses
	runs := countRuns(&a, chart.Coverage{Name: "demo"}, nil)
	for i := range chartAnalysesKept + 1 {
		a.analyze(t.Context(), [32]byte{7, byte(i), byte(i >> 8)}, emptyChart)
	}
	if n := len(a.done); n != chartAnalysesKept {
		t.Errorf("the cache holds %d analyses, want %d", n, chartAnalysesKept)
	}
	a.analyze(t.Context(), [32]byte{7, 0, 0}, emptyChart)
	if n := runs.Load(); n != chartAnalysesKept+2 {
		t.Errorf("%d runs, want %d: the oldest analysis should have been evicted", n, chartAnalysesKept+2)
	}
}

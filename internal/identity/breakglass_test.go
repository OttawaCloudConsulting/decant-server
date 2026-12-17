// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// newBreakGlassService returns a sign-in service with the break-glass Admin root, whose password
// it returns, and a sleep that moves the test clock and records each wait.
func newBreakGlassService(t *testing.T) (*Service, *testClock, *recordingHasher, string, *[]time.Duration) {
	t.Helper()
	s, _, clock, h := newSignInService(t)
	password := mustBootstrap(t, s, "root")
	mustBreakGlass(t, s, "root")
	var waits []time.Duration
	s.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		clock.advance(d)
		return nil
	}
	return s, clock, h, password, &waits
}

// logBuffer collects the default logger's lines until the test ends.
func logBuffer(t *testing.T) *strings.Builder {
	var mu sync.Mutex
	var b strings.Builder
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return b.Write(p)
	}), nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &b
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestBreakGlassNeverLocked: 50 failures for the break-glass Admin, 10 from each of 5 sources so
// that no source passes its limit, never lock it. Each attempt waits out a delay that doubles from
// 1 second and stops at 60, and raises the alert: break_glass_used, break_glass_sign_ins and a
// WARN line. The right password then signs in.
func TestBreakGlassNeverLocked(t *testing.T) {
	ctx := context.Background()
	s, _, _, password, waits := newBreakGlassService(t)
	logs := logBuffer(t)
	alerts := breakGlassSignIns.Value()

	var want []time.Duration
	for i := range 50 {
		source := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 1+i/10))
		if _, _, err := s.SignIn(ctx, source, "root", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("failure %d: %v, want ErrUnauthenticated", i+1, err)
		}
		if i > 0 {
			want = append(want, min(time.Minute, time.Second<<min(i-1, 6)))
		}
	}
	if !slices.Equal(*waits, want) {
		t.Errorf("waits %v, want %v", *waits, want)
	}
	if _, _, err := s.SignIn(ctx, client, "root", password); err != nil {
		t.Errorf("the right password after 50 failures: %v", err)
	}
	if got := (*waits)[len(*waits)-1]; len(*waits) != 50 || got != time.Minute {
		t.Errorf("the right password waited %v after %d waits, want 1m0s after 49", got, len(*waits)-1)
	}

	db := s.db
	for _, c := range []struct {
		query string
		want  int
	}{
		{`SELECT count(*) FROM audit_event WHERE kind = 'break_glass_used' AND detail ->> 'reason' = 'bad_password' AND actor = ''`, 50},
		{`SELECT count(*) FROM audit_event WHERE kind = 'break_glass_used' AND detail ->> 'reason' IS NULL AND actor = 'root'`, 1},
		{`SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed' AND detail ->> 'account' = 'root'`, 50},
		{`SELECT count(*) FROM audit_event WHERE kind = 'account_locked'`, 0},
		{`SELECT locked_until FROM identity_account WHERE id = 'root'`, 0},
	} {
		if n := count(t, db, c.query); n != c.want {
			t.Errorf("%s: %d, want %d", c.query, n, c.want)
		}
	}
	if n := breakGlassSignIns.Value() - alerts; n != 51 {
		t.Errorf("break_glass_sign_ins rose by %d, want 51", n)
	}
	if n := strings.Count(logs.String(), `level=WARN msg="identity: break-glass account used" account=root`); n != 51 {
		t.Errorf("%d WARN lines for root, want 51", n)
	}
}

// TestBreakGlassLimitedFirst: once a source has 20 failures for names that do not exist, its next
// attempt for the break-glass Admin gets a *LimitedError, writes nothing, raises no alert and
// costs no hash. Only sign_in_limited counts it.
func TestBreakGlassLimitedFirst(t *testing.T) {
	ctx := context.Background()
	s, clock, h, password, waits := newBreakGlassService(t)
	for i := range sourceLimit {
		if _, _, err := s.SignIn(ctx, mallory, fmt.Sprintf("nobody-%d", i), rand.Text()); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("failure %d: %v", i+1, err)
		}
		clock.advance(time.Second)
	}
	before, alerts, limited, calls := dump(t, s.db), breakGlassSignIns.Value(), signInLimited.Value(), h.calls.Load()
	var le *LimitedError
	if _, _, err := s.SignIn(ctx, mallory, "root", password); !errors.As(err, &le) {
		t.Fatalf("the break-glass Admin from the limited source: %v, want a *LimitedError", err)
	}
	if after := dump(t, s.db); after != before {
		t.Errorf("the limited attempt changed the database:\n%s\nwant\n%s", after, before)
	}
	if n := breakGlassSignIns.Value() - alerts; n != 0 {
		t.Errorf("break_glass_sign_ins rose by %d, want 0", n)
	}
	if n := signInLimited.Value() - limited; n != 1 {
		t.Errorf("sign_in_limited rose by %d, want 1", n)
	}
	if n := h.calls.Load() - calls; n != 0 || len(*waits) != 0 {
		t.Errorf("%d hashes and waits %v, want none", n, *waits)
	}
}

// hookHasher runs hook once, after its first check, on the goroutine of that check.
type hookHasher struct {
	*recordingHasher
	hook func()
}

func (h *hookHasher) check(encoded, password string) bool {
	ok := h.recordingHasher.check(encoded, password)
	if hook := h.hook; hook != nil {
		h.hook = nil
		hook()
	}
	return ok
}

// TestBreakGlassWaitsAgain: an attempt that was checked while another attempt's failure moved
// the wait goes back to wait out the new delay, so two attempts are never checked in one delay.
func TestBreakGlassWaitsAgain(t *testing.T) {
	ctx := context.Background()
	s, _, h, password, waits := newBreakGlassService(t)
	s.slots = make(chan struct{}, 2)
	if _, _, err := s.SignIn(ctx, mallory, "root", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal(err)
	}
	if _, _, err := s.SignIn(ctx, mallory, "root", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal(err)
	}
	// The next attempt waits 2 seconds. While it hashes, another attempt fails, which makes the
	// wait 4 seconds from now.
	var other error
	s.hasher = &hookHasher{recordingHasher: h, hook: func() { _, _, other = s.SignIn(ctx, mallory, "root", rand.Text()) }}
	calls := h.calls.Load()
	if _, _, err := s.SignIn(ctx, client, "root", password); err != nil {
		t.Fatalf("the right password: %v", err)
	}
	if !errors.Is(other, ErrUnauthenticated) {
		t.Errorf("the other attempt: %v, want ErrUnauthenticated", other)
	}
	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}; !slices.Equal(*waits, want) {
		t.Errorf("waits %v, want %v", *waits, want)
	}
	if n := h.calls.Load() - calls; n != 3 {
		t.Errorf("%d hashes, want 3: the right password twice and the other attempt once", n)
	}
	if n := count(t, s.db, `SELECT count(*) FROM audit_event WHERE kind = 'break_glass_used'`); n != 4 {
		t.Errorf("%d break_glass_used events, want 4: three failures and one sign-in", n)
	}
}

// whoKey tags the context of an attempt in the parking tests, so that their sleep knows whose
// attempt waits.
type whoKey struct{}

// parkingLot replaces a service's sleep: each attempt that waits parks until the test wakes it,
// or its context ends. It tracks the attempts that the test started, so the test can wait until
// each one has either parked or finished.
type parkingLot struct {
	t        *testing.T
	s        *Service
	ctx      context.Context
	wg       sync.WaitGroup
	mu       sync.Mutex
	cond     *sync.Cond
	parked   []parkedAttempt
	launched int
	results  map[string][]error
}

type parkedAttempt struct {
	who  string
	wake chan struct{}
}

func newParkingLot(t *testing.T, s *Service) *parkingLot {
	ctx, cancel := context.WithCancel(context.Background())
	p := &parkingLot{t: t, s: s, ctx: ctx, results: map[string][]error{}}
	p.cond = sync.NewCond(&p.mu)
	s.sleep = func(ctx context.Context, _ time.Duration) error {
		a := parkedAttempt{who: ctx.Value(whoKey{}).(string), wake: make(chan struct{})}
		p.mu.Lock()
		p.parked = append(p.parked, a)
		p.cond.Broadcast()
		p.mu.Unlock()
		select {
		case <-a.wake:
			return nil
		case <-ctx.Done():
			p.mu.Lock()
			p.parked = slices.DeleteFunc(p.parked, func(b parkedAttempt) bool { return b.wake == a.wake })
			p.mu.Unlock()
			return ctx.Err()
		}
	}
	tick := time.NewTicker(10 * time.Millisecond)
	go func() {
		for {
			select {
			case <-tick.C:
				p.cond.Broadcast()
			case <-ctx.Done():
				return
			}
		}
	}()
	t.Cleanup(func() { cancel(); tick.Stop(); p.wg.Wait() })
	return p
}

// start starts who's attempt to sign in as root from source with password.
func (p *parkingLot) start(who string, source netip.Addr, password string) {
	p.mu.Lock()
	p.launched++
	p.mu.Unlock()
	p.wg.Go(func() {
		_, _, err := p.s.SignIn(context.WithValue(p.ctx, whoKey{}, who), source, "root", password)
		p.mu.Lock()
		p.results[who] = append(p.results[who], err)
		p.cond.Broadcast()
		p.mu.Unlock()
	})
}

// quiet waits until every attempt has parked or finished.
func (p *parkingLot) quiet() {
	p.t.Helper()
	deadline := time.Now().Add(testBudget)
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		finished := 0
		for _, errs := range p.results {
			finished += len(errs)
		}
		if len(p.parked)+finished == p.launched {
			return
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("%d attempts parked and %d finished of %d after %v", len(p.parked), finished, p.launched, testBudget)
		}
		p.cond.Wait()
	}
}

// wakeOne wakes the oldest parked attempt of who, and waits until it parks again or finishes.
func (p *parkingLot) wakeOne(who string) bool {
	p.t.Helper()
	p.mu.Lock()
	i := slices.IndexFunc(p.parked, func(a parkedAttempt) bool { return a.who == who })
	if i < 0 {
		p.mu.Unlock()
		return false
	}
	a := p.parked[i]
	p.parked = slices.Delete(p.parked, i, i+1)
	p.mu.Unlock()
	close(a.wake)
	p.quiet()
	return true
}

func (p *parkingLot) count(who string) (parked int, results []error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.parked {
		if a.who == who {
			parked++
		}
	}
	return parked, slices.Clone(p.results[who])
}

// TestBreakGlassWaitersPerSource: once the break-glass Admin has failed, one source may have only
// one attempt for them waiting. Of 10 wrong passwords sent at once from mallory, one waits and the
// other 9 get a *LimitedError for the rest of the wait, with no hash. The Admin's right password
// from another source then signs in within 2 rounds, even when every round wakes mallory's
// attempts first, which is the order worst for the Admin.
func TestBreakGlassWaitersPerSource(t *testing.T) {
	const k = 10
	ctx := context.Background()
	s, clock, h, password, _ := newBreakGlassService(t)
	if _, _, err := s.SignIn(ctx, mallory, "root", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal(err)
	}
	p := newParkingLot(t, s)
	calls := h.calls.Load()
	for range k {
		p.start("mallory", mallory, rand.Text())
	}
	p.quiet()
	parked, results := p.count("mallory")
	var limited int
	for _, err := range results {
		var le *LimitedError
		if !errors.As(err, &le) || le.RetryAfter <= 0 || le.RetryAfter > time.Second {
			t.Errorf("a refused attempt: %v, want a *LimitedError for at most the 1s wait", err)
			continue
		}
		limited++
	}
	if parked != 1 || limited != k-1 {
		t.Errorf("of %d attempts at once from one source, %d wait and %d are limited, want 1 and %d", k, parked, limited, k-1)
	}
	if n := h.calls.Load() - calls; n != 0 {
		t.Errorf("%d hashes before any wait ended, want 0", n)
	}

	p.start("admin", client, password)
	p.quiet()
	round := 0
	for {
		_, done := p.count("admin")
		if len(done) > 0 {
			if done[0] != nil {
				t.Fatalf("the Admin's right password: %v", done[0])
			}
			break
		}
		if round++; round > k+1 {
			t.Fatalf("the Admin did not sign in in %d rounds", k+1)
		}
		// A round checks one attempt: the first one woken after the wait ends.
		clock.advance(maxBreakGlassWait)
		p.wakeOne("mallory")
		p.wakeOne("admin")
	}
	if round > 2 {
		t.Errorf("the Admin signed in in round %d, want within 2: each of mallory's waiting attempts was checked first", round)
	}
}

// TestBreakGlassWaiterReleasedOnCancel: an attempt whose request ends while it waits frees its
// source's place, so the source's next attempt waits rather than being limited.
func TestBreakGlassWaiterReleasedOnCancel(t *testing.T) {
	ctx := context.Background()
	s, _, _, _, _ := newBreakGlassService(t)
	if _, _, err := s.SignIn(ctx, mallory, "root", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal(err)
	}
	parked := make(chan struct{}, 4)
	s.sleep = func(ctx context.Context, _ time.Duration) error {
		parked <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	wait := func() (context.CancelFunc, chan error) {
		c, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { _, _, err := s.SignIn(c, mallory, "root", rand.Text()); done <- err }()
		select {
		case <-parked:
		case err := <-done:
			t.Fatalf("an attempt from a source with no other attempt waiting: %v, want it to wait", err)
		}
		return cancel, done
	}
	cancel, done := wait()
	var le *LimitedError
	bounded, stop := context.WithTimeout(ctx, time.Second)
	_, _, err := s.SignIn(bounded, mallory, "root", rand.Text())
	stop()
	if !errors.As(err, &le) {
		t.Errorf("a second attempt from the source while one waits: %v, want a *LimitedError", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("the canceled attempt: %v, want context.Canceled", err)
	}
	cancel, done = wait()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("the next canceled attempt: %v, want context.Canceled", err)
	}
}

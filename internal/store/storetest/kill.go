// SPDX-License-Identifier: AGPL-3.0-or-later

package storetest

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const (
	childEnv = "STORETEST_KILL_DB"
	// maxDelay bounds the random wait between the child's first acknowledgement and the kill.
	maxDelay = 250 * time.Millisecond
)

// Kill is a crash test: a child process writes and acknowledges ids, the parent kills it with
// SIGKILL at a random moment, reopens the file, and checks that the database is intact and holds
// every acknowledged id. The database file persists across rounds, so each round also recovers
// what the previous kill left behind.
type Kill struct {
	Rounds int
	// Write runs in the child on the opened database. It migrates the schemas it needs, then
	// writes until it is killed. It must call ack with an id only after the write holding that id
	// has returned without error. ack is safe for concurrent use. Ids must be unique across rounds.
	Write func(ctx context.Context, db *store.DB, ack func(id string)) error
	// Missing runs in the parent on the reopened database and returns the ids in acked that the
	// database does not hold.
	Missing func(ctx context.Context, db *store.DB, acked []string) ([]string, error)
}

// Run must be called from a top-level test. It re-runs that test in a child process, where Run
// calls k.Write and never returns.
func (k Kill) Run(t *testing.T) {
	if path := os.Getenv(childEnv); path != "" {
		os.Exit(k.child(path))
	}
	path := filepath.Join(t.TempDir(), "kill.db")
	seed := uint64(time.Now().UnixNano())
	rng := rand.New(rand.NewPCG(seed, 0))
	t.Logf("seed %d, database %s", seed, path)
	var acked []string
	for round := 1; round <= k.Rounds; round++ {
		delay := time.Duration(rng.Int64N(int64(maxDelay)))
		got, err := k.kill(t.Name(), path, delay)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		acked = append(acked, got...)
		missing, integrity, err := k.check(path, acked)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		t.Logf("round %2d: killed %v after the first ack, %d acked this round, %d acked in all, %d missing, integrity_check %s",
			round, delay.Round(time.Millisecond), len(got), len(acked), len(missing), integrity)
		if integrity != "ok" {
			t.Fatalf("round %d: integrity_check returned %q", round, integrity)
		}
		if len(missing) > 0 {
			t.Fatalf("round %d: %d acknowledged ids are missing, first %q", round, len(missing), missing[0])
		}
	}
}

func (k Kill) child(path string) int {
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	acks := os.NewFile(3, "acks")
	var mu sync.Mutex
	err = k.Write(ctx, db, func(id string) {
		mu.Lock()
		defer mu.Unlock()
		if _, err := io.WriteString(acks, id+"\n"); err != nil {
			os.Exit(3)
		}
	})
	fmt.Fprintf(os.Stderr, "Write returned before the kill: %v\n", err)
	return 2
}

// kill runs one child, kills it delay after its first acknowledgement, and returns every id it
// acknowledged on a complete line.
func (k Kill) kill(test, path string, delay time.Duration) ([]string, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^"+regexp.QuoteMeta(test)+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), childEnv+"="+path)
	cmd.ExtraFiles = []*os.File{w}
	var stderr bytes.Buffer
	cmd.Stdout = &stderr
	cmd.Stderr = &stderr
	err = cmd.Start()
	w.Close()
	if err != nil {
		return nil, err
	}
	var ids []string
	first := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		br := bufio.NewReader(r)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if ids == nil {
				close(first)
			}
			ids = append(ids, strings.TrimSuffix(line, "\n"))
		}
	}()
	select {
	case <-first:
		time.Sleep(delay)
	case <-done:
	case <-time.After(30 * time.Second):
	}
	cmd.Process.Kill()
	err = cmd.Wait()
	<-done
	if len(ids) == 0 {
		return nil, fmt.Errorf("child acknowledged nothing (%v); output:\n%s", err, &stderr)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return nil, fmt.Errorf("child was not killed: %v; output:\n%s", err, &stderr)
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		return nil, fmt.Errorf("child ended with %v, not SIGKILL; output:\n%s", exit, &stderr)
	}
	return ids, nil
}

func (k Kill) check(path string, acked []string) (missing []string, integrity string, err error) {
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		return nil, "", err
	}
	defer db.Close()
	err = db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow("PRAGMA integrity_check").Scan(&integrity)
	})
	if err != nil {
		return nil, "", err
	}
	missing, err = k.Missing(ctx, db, acked)
	return missing, integrity, err
}

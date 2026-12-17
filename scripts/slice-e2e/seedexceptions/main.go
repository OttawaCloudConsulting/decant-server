// SPDX-License-Identifier: AGPL-3.0-or-later

// Command seedexceptions writes approved exceptions into the database of a stopped decant serve,
// for P52's perf box. It asks and approves through policy's own RequestException and
// ApproveException, so each exception is a row, a rule and two events, as through the API.
// Exception i is for the person bench-<i>, for one version of the i-th package named, round robin,
// so every request for one of the packages carries about n/len(packages) rules whose scope does
// not match its consumer.
//
//	go run ./scripts/slice-e2e/seedexceptions -db PATH [-repo npm-public] [-n 1000] PACKAGE...
//
// The people need not exist as accounts: a consumer-scoped rule names its person, and Decide
// compares the name with each request's consumer. decant serve must be stopped while it runs,
// because policy reads its rules only at startup.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func main() {
	path := flag.String("db", "", "decant database to write into")
	repo := flag.String("repo", "npm-public", "the npm repository that the exceptions name")
	n := flag.Int("n", 1000, "exceptions to ask for and approve")
	flag.Parse()
	packages := flag.Args()
	if *path == "" || len(packages) == 0 || *n < 1 {
		flag.Usage()
		log.Fatal("seedexceptions needs -db and at least one package")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{Path: *path})
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		log.Fatal(err)
	}
	defer rec.Close()
	pol, err := policy.New(ctx, db, rec, policy.Config{Repos: map[core.RepoID]core.Ecosystem{core.RepoID(*repo): core.NPM}})
	if err != nil {
		log.Fatal(err)
	}
	start := time.Now()
	approver := identity.Actor{ID: "bench-analyst"}
	for i := range *n {
		person := core.Consumer{ID: core.ConsumerID(fmt.Sprintf("bench-%04d", i)), Kind: core.ConsumerUser}
		x, err := pol.RequestException(ctx, person, policy.ExceptionRequest{
			Repo: core.RepoID(*repo), Package: packages[i%len(packages)], Versions: []string{fmt.Sprintf("0.0.%d", i)},
			Reason: "P52 perf box", ExpiresIn: policy.MaxExceptionLife,
		})
		if err != nil {
			log.Fatal(err)
		}
		if _, err := pol.ApproveException(ctx, approver, x.ID, 0, ""); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("seedexceptions: %d approved exceptions over %v in %v; %d rules at policy generation %d\n",
		*n, packages, time.Since(start).Round(time.Millisecond), len(pol.Current().Rules()), pol.Current().Gen())
}

// SPDX-License-Identifier: AGPL-3.0-or-later

// Command load-runner is the shared performance measurement harness for Decant ecosystems
// (Go, and later Cargo, RubyGems, and Composer). It runs unchanged from bash and PowerShell,
// replays recorded upstream & redirect responses locally with zero external traffic, runs each
// round with fresh client and Decant caches, verifies every expected file and audit event,
// records wall time and peak RSS memory, and writes results in Go benchmark format for benchstat.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	ctx := context.Background()
	switch os.Args[1] {
	case "record":
		err = runRecord(ctx, os.Args[2:])
	case "client":
		err = runClient(ctx, os.Args[2:])
	case "metadata":
		err = runMetadata(ctx, os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "load-runner:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: load-runner record|client|metadata [flags]")
	os.Exit(2)
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	return fs
}

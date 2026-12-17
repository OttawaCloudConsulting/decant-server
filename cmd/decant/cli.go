// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !desktop && !agentfixture

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

const usage = `usage:
  decant version
  decant serve -config <file>              until bootstrap is done, DECANT_BOOTSTRAP_TOKEN must be set
  decant reopen-bootstrap -config <file>   lets the next serve bootstrap a new local Admin`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("decant", version())
	case "serve", "reopen-bootstrap":
		fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
		path := fs.String("config", "", "path to the JSON config file")
		fs.Parse(os.Args[2:])
		if *path == "" || fs.NArg() > 0 {
			fmt.Fprintln(os.Stderr, usage)
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		var err error
		if os.Args[1] == "serve" {
			err = serve(ctx, *path, os.Getenv("DECANT_BOOTSTRAP_TOKEN"))
		} else {
			err = reopenBootstrap(ctx, *path, os.Stdout)
		}
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "decant:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}

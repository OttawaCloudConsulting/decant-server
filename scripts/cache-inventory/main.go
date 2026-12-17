// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
)

func main() {
	db := flag.String("db", "", "path to the cleanly stopped Decant database")
	blobs := flag.String("blobs", "", "path to the matching blob directory")
	reclaim := flag.Bool("reclaim", false, "preview verified orphan removal under the offline lock")
	var apply string
	flag.Func("apply", "apply a reviewed -reclaim preview token", func(token string) error {
		if token == "" {
			return fmt.Errorf("missing preview token")
		}
		apply = token
		return nil
	})
	flag.Parse()
	if *db == "" || *blobs == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	var report any
	var err error
	if *reclaim || apply != "" {
		var result cache.ReclaimReport
		result, err = cache.Reclaim(context.Background(), *db, *blobs, apply)
		if err != nil && apply != "" {
			fmt.Fprintf(os.Stderr, "Removed %d files (%d bytes) before stopping.\n", result.Removed, result.ReclaimedBytes)
		}
		report = result
	} else {
		report, err = cache.Inventory(context.Background(), *db, *blobs)
	}
	if err == nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(report)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cache-inventory:", err)
		os.Exit(1)
	}
}

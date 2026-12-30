// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build windows

package main

import "os"

func sampleProcessRSSBytes(int) int64 { return 0 }

func exitPeakRSSBytes(*os.ProcessState) int64 { return 0 }

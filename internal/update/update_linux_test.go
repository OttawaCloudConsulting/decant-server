// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAppImage builds a program that prints 0.14.2 for -version, unless it inherited APPIMAGE.
// marked adds the AppImage type 2 mark, which Linux ignores when it runs the program.
func fakeAppImage(t *testing.T, marked bool) string {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("needs the go command")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte(`package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "-version" {
		os.Exit(2)
	}
	if os.Getenv("APPIMAGE") != "" {
		fmt.Println("inherited")
		return
	}
	fmt.Println("0.14.2")
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, appImageName)
	cmd := exec.Command(gobin, "build", "-o", out, src)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v: %s", err, msg)
	}
	if marked {
		f, err := os.OpenFile(out, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte("AI\x02"), 8); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	return out
}

func TestAppImageVerify(t *testing.T) {
	t.Setenv("APPIMAGE", "/old/Decant.AppImage")
	image := fakeAppImage(t, true)
	if err := appImageVerify(t.Context(), image, "0.14.2"); err != nil {
		t.Errorf("a correct AppImage: %v", err)
	}
	if err := appImageVerify(t.Context(), image, "0.15.0"); err == nil || !strings.Contains(err.Error(), `version "0.14.2"`) {
		t.Errorf("another version: %v", err)
	}
	if err := appImageVerify(t.Context(), fakeAppImage(t, false), "0.14.2"); err == nil || !strings.Contains(err.Error(), "not an AppImage") {
		t.Errorf("a plain program: %v", err)
	}
	script := filepath.Join(t.TempDir(), appImageName)
	os.WriteFile(script, []byte("#!/bin/sh\necho 0.14.2\n"), 0o755)
	if err := appImageVerify(t.Context(), script, "0.14.2"); err == nil {
		t.Error("accepted a script")
	}
}

func TestStageAppImage(t *testing.T) {
	src := filepath.Join(t.TempDir(), "download")
	os.WriteFile(src, []byte("new AppImage"), 0o600)
	dest := t.TempDir()
	if err := stageAppImage(t.Context(), src, dest); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dest, appImageName))
	if err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Errorf("staged: %v, %v", info, err)
	}
}

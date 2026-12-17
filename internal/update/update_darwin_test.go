// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build darwin

package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// signedApp builds a Decant.app that carries version, signed ad hoc as build-macos.sh signs it,
// and returns its zip.
func signedApp(t *testing.T, version string) []byte {
	t.Helper()
	src := t.TempDir()
	app := filepath.Join(src, "Decant.app")
	if err := os.MkdirAll(filepath.Join(app, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Decant</string>
<key>CFBundleIdentifier</key><string>` + bundleID + `</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>` + version + `</string>
</dict></plist>`
	if err := os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "Contents", "MacOS", "Decant"), []byte("#!/bin/sh\necho "+version+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", name, err, out)
		}
	}
	run("codesign", "--force", "--sign", "-", app)
	zipPath := filepath.Join(src, "Decant-macOS.zip")
	run("ditto", "-c", "-k", "--keepParent", app, zipPath)
	body, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// Everything here is real except the feed: the zip, the unpacking, the signature check, the swap
// and the cleanup.
func TestInstallWithMacOSTools(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	f.zip = signedApp(t, "0.14.2")
	m := newManager(t, f, "0.14.1")
	m.extract, m.verify = dittoExtract, codesignVerify
	root := filepath.Dir(filepath.Dir(m.cfg.Dir))
	old := filepath.Join(root, "Applications", "Decant.app")
	m.executable = func() (string, error) { return filepath.Join(old, "Contents", "MacOS", "Decant"), nil }
	opened := filepath.Join(root, "opened")
	opener := filepath.Join(root, "open.sh")
	if err := os.WriteFile(opener, []byte("#!/bin/sh\necho \"$1\" >"+opened+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.opener, m.pid = opener, func() int { return deadPID(t) }

	if st := m.Check(t.Context(), false); st.State != StateAvailable || st.Blocker != "" {
		t.Fatalf("%+v", st)
	}
	if st := download(t, m); st.State != StateReady {
		t.Fatalf("%+v", st)
	}
	if err := m.Install(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the helper to reopen the app", func() bool {
		_, err := os.Stat(opened)
		return err == nil
	})
	if out, err := exec.Command(filepath.Join(old, "Contents", "MacOS", "Decant")).Output(); err != nil || strings.TrimSpace(string(out)) != "0.14.2" {
		t.Errorf("installed app prints %q, %v", out, err)
	}
	if out, err := exec.Command("codesign", "--verify", "--strict", old).CombinedOutput(); err != nil {
		t.Errorf("the installed app is not validly signed: %v: %s", err, out)
	}
	for _, left := range []string{m.cfg.Dir, old + ".update", old + ".previous"} {
		if _, err := os.Stat(left); !os.IsNotExist(err) {
			t.Errorf("%s was left behind: %v", left, err)
		}
	}
}

func TestVerifyRejectsTheWrongApp(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Decant-macOS.zip"), signedApp(t, "0.14.2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dittoExtract(t.Context(), filepath.Join(dir, "Decant-macOS.zip"), dir); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(dir, "Decant.app")
	if err := codesignVerify(t.Context(), app, "0.14.2"); err != nil {
		t.Errorf("a correct app: %v", err)
	}
	if err := codesignVerify(t.Context(), app, "0.15.0"); err == nil {
		t.Error("accepted an app of another version")
	}
	if err := os.WriteFile(filepath.Join(app, "Contents", "MacOS", "Decant"), []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := codesignVerify(t.Context(), app, "0.14.2"); err == nil {
		t.Error("accepted a tampered app")
	}
}

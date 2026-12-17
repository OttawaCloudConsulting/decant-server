// SPDX-License-Identifier: AGPL-3.0-or-later

package helm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const header = "apiVersion: v2\nname: demo\nversion: 1.2.3+build.7\n"

type entry struct{ name, body string }

var metadataFile = entry{"demo/Chart.yaml", header}

func archive(t *testing.T, files ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, file := range files {
		h := &tar.Header{Name: file.name, Size: int64(len(file.body)), Mode: 0644}
		if file.body == "SYMLINK" {
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, "Chart.yaml", 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := w.Write([]byte(file.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func compress(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func analyze(t *testing.T, files ...entry) (Coverage, error) {
	t.Helper()
	return Analyze(bytes.NewReader(compress(t, archive(t, files...))))
}

func TestHelmPackage(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed")
	}
	dir := t.TempDir()
	chart := filepath.Join(dir, "demo")
	if err := os.MkdirAll(filepath.Join(chart, "templates"), 0755); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"Chart.yaml":  header,
		"values.yaml": "image: {registry: localhost:5000, repository: team/web, tag: '2.0'}\n",
		"templates/pod.yaml": `apiVersion: v1
kind: Pod
metadata: {name: demo}
spec:
  containers:
  - name: web
    image: "{{ .Values.image.registry }}/{{ .Values.image.repository }}:{{ .Values.image.tag }}"
  - name: sidecar
    image: busybox:1
`,
	} {
		if err := os.WriteFile(filepath.Join(chart, file), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command(helm, "package", chart, "--destination", dir).CombinedOutput(); err != nil {
		t.Fatalf("helm package: %v: %s", err, out)
	}
	f, err := os.Open(filepath.Join(dir, "demo-1.2.3+build.7.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := Analyze(f)
	if err != nil || got.Name != "demo" || got.Version != "1.2.3+build.7" ||
		!slices.Equal(got.Images, []string{"busybox:1", "localhost:5000/team/web:2.0"}) ||
		!slices.Equal(got.Missing, []string{"templates/pod.yaml", "values.yaml"}) {
		t.Fatalf("Analyze = %+v, %v", got, err)
	}
}

func TestLiteralImages(t *testing.T) {
	digest := "registry.example/team/worker@sha256:" + strings.Repeat("f", 64)
	got, err := analyze(t, entry{"demo/templates/pod.yaml", `
# image: ignored
spec:
  initContainers:
  - {name: worker, "image": '` + digest + `'}
  containers:
  - image: busybox:latest
  - image: "localhost:5000/team/app:dev_2"
---
spec: {containers: [{image: busybox:latest}, {image: alpine}]}
`}, metadataFile, entry{"demo/README.md", "image: ignore"}, entry{"demo/values.yaml", "replicas: 2"})
	if err != nil || len(got.Missing) != 0 || !slices.Equal(got.Images, []string{"alpine", "busybox:latest", "localhost:5000/team/app:dev_2", digest}) {
		t.Fatalf("Analyze = %+v, %v", got, err)
	}
}

func TestIncomplete(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		file, body string
		images     []string
	}{
		{"values.yaml", "image: alpine:3", []string{"alpine:3"}},
		{"values.yaml", "sidecar:\n  image:\n    repository: demo/sidecar\n    tag: 12", []string{"demo/sidecar:12"}},
		{"values.yaml", "image: {repository: demo, digest: " + digest + "}", []string{"demo@" + digest}},
		{"values.yaml", "image: {repository: demo, tag: ''}", nil},
		{"templates/a.yaml", "image: {{ .Values.image }}", nil},
		{"templates/a.yaml", "{{ include \"my.pod\" . }}", nil},
		{"templates/a.yaml", "{{- if .Values.enabled }}\nimage: 'demo:7' # hello\n{{- end }}", []string{"demo:7"}},
		{"templates/a.yaml", "image: \"\"", nil},
		{"templates/a.yaml", "image: $REGISTRY/app:latest", nil},
		{"templates/a.yaml", "image: null", nil},
		{"templates/a.yaml", "image: registry/app@sha256:bad", nil},
		{"templates/a.yaml", "image: https://example.com/image:3", nil},
		{"templates/a.yaml", "name: &v app:1\nimage: *v", nil},
		{"templates/a.yaml", "image: app:1\nimage: app:2", []string{"app:1", "app:2"}},
		{"templates/a.yaml", "broken: [", nil},
		{"charts/dep.tgz", "nested", nil},
		{"charts/dep/templates/pod.yaml", "image: nested:1", []string{"nested:1"}},
	} {
		got, err := analyze(t, metadataFile, entry{"demo/" + tc.file, tc.body})
		if err != nil || !slices.Equal(got.Images, tc.images) || !slices.Equal(got.Missing, []string{tc.file}) {
			t.Errorf("%q: %+v, %v", tc.body, got, err)
		}
	}
}

func TestBadArchives(t *testing.T) {
	raw := archive(t, metadataFile)
	good := compress(t, raw)
	badCRC := bytes.Clone(good)
	badCRC[len(badCRC)-8] ^= 1
	for name, data := range map[string][]byte{
		"plain tar":      raw,
		"bad tar":        compress(t, []byte("invalid")),
		"truncated tar":  compress(t, raw[:len(raw)-512]),
		"truncated gzip": good[:len(good)-1],
		"checksum":       badCRC,
		"trailing byte":  append(bytes.Clone(good), 1),
		"second gzip":    append(bytes.Clone(good), good...),
		"second tar":     compress(t, append(bytes.Clone(raw), raw...)),
	} {
		if got, err := Analyze(bytes.NewReader(data)); err == nil || got.Name != "" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for _, file := range []entry{
		metadataFile, {"demo/../Chart.yaml", header}, {"/demo/Chart.yaml", header},
		{"demo//values.yaml", ""}, {"demo/..\\a", ""}, {"demo/a", "SYMLINK"},
		{"other/values.yaml", ""}, {"demo/x", strings.Repeat("a", maxFile+1)},
	} {
		if _, err := analyze(t, metadataFile, file); err == nil {
			t.Errorf("accepted entry %q", file.name)
		}
	}
	if _, err := analyze(t, entry{"demo/README", ""}); err == nil {
		t.Error("accepted absent Chart.yaml")
	}
	for _, body := range []string{"", "[", "name: demo", header + "name: other", header + "---\n" + header, strings.Replace(header, "demo", "other", 1), strings.Replace(header, "1.2.3+build.7", "latest", 1)} {
		if _, err := analyze(t, entry{metadataFile.name, body}); err == nil {
			t.Errorf("accepted Chart.yaml %q", body)
		}
	}
}

func TestImageLimit(t *testing.T) {
	var images strings.Builder
	for i := 0; i <= maxImages; i++ {
		fmt.Fprintf(&images, "- image: test:%d\n", i)
	}
	if _, err := analyze(t, metadataFile, entry{"demo/templates/a.yaml", images.String()}); err == nil {
		t.Fatal("accepted excessive distinct images")
	}
}

func TestDependenciesAreIncomplete(t *testing.T) {
	got, err := analyze(t, entry{metadataFile.name, header + "dependencies:\n  - name: child\n    version: 1.2.3\n"})
	if err != nil || !slices.Equal(got.Missing, []string{"Chart.yaml"}) {
		t.Fatalf("Analyze = %+v, %v", got, err)
	}
}

func TestEntryLimit(t *testing.T) {
	files := []entry{metadataFile}
	for i := 0; i < maxEntries; i++ {
		files = append(files, entry{fmt.Sprintf("demo/files/%d", i), ""})
	}
	if _, err := analyze(t, files...); err == nil {
		t.Fatal("accepted excessive tar entries")
	}
}

func TestExpandedLimit(t *testing.T) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(archive(t, metadataFile)); err != nil {
		t.Fatal(err)
	}
	var pad [32768]byte
	for i := 0; i < maxExpanded; i += len(pad) {
		if _, err := w.Write(pad[:]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Analyze(&b); err == nil {
		t.Fatal("accepted excessive padding")
	}
}

// A key with an explicit tag other than !!str may decode to image, so its file is not
// understood. A tagged value under image is not recorded.
func TestTaggedKeys(t *testing.T) {
	for _, tc := range []struct {
		body            string
		images, missing []string
	}{
		{"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: x\n    !!binary aW1hZ2U=: evil.example.com/team/backdoor:1.0\n", nil, []string{"templates/a.yaml"}},
		{"spec: {containers: [{!custom image: alpine:3}]}", []string{"alpine:3"}, []string{"templates/a.yaml"}},
		{"spec: {containers: [{image: !!binary YWxwaW5lOjM=}]}", nil, []string{"templates/a.yaml"}},
		{"spec: {containers: [{!!str image: alpine:3}]}", []string{"alpine:3"}, nil},
	} {
		got, err := analyze(t, metadataFile, entry{"demo/templates/a.yaml", tc.body})
		if err != nil || !slices.Equal(got.Images, tc.images) || !slices.Equal(got.Missing, tc.missing) {
			t.Errorf("%q: %+v, %v", tc.body, got, err)
		}
	}
}

// Keys whose tag is implicit, such as unquoted numbers and booleans, are understood.
func TestPlainScalarKeys(t *testing.T) {
	got, err := analyze(t, metadataFile,
		entry{"demo/values.yaml", "replicas: 2\n1: one\ntrue: yes\nnull: nothing\n3.5: half\n"},
		entry{"demo/templates/a.yaml", "data:\n  1: a\n  false: b\nspec: {containers: [{image: alpine:3}]}\n"})
	if err != nil || !slices.Equal(got.Images, []string{"alpine:3"}) || len(got.Missing) != 0 {
		t.Fatalf("Analyze = %+v, %v", got, err)
	}
}

// SPDX-License-Identifier: AGPL-3.0-or-later

package nuget_test

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/nuget"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func BenchmarkPerfNuGet(b *testing.B) {
	baseURL, _ := url.Parse("https://decant.example/nuget/")
	a := nuget.Adapter{}
	ctx := context.Background()

	var buf bytes.Buffer
	buf.WriteString(`{"versions":[`)
	for i := range 1500 {
		if i > 0 {
			buf.WriteByte(',')
		}
		if i%5 == 0 {
			fmt.Fprintf(&buf, `"%d.%d.%d-beta.%d"`, i/100+1, (i/10)%10, i%10, i%7)
		} else {
			fmt.Fprintf(&buf, `"%d.%d.%d"`, i/100+1, (i/10)%10, i%10)
		}
	}
	buf.WriteString(`]}`)
	body := buf.Bytes()

	req, err := a.Parse(core.Inbound{Method: "GET", Path: "/v3-flatcontainer/awssdk.core/index.json"})
	if err != nil {
		b.Fatal(err)
	}
	src := adaptertest.Source{req.Upstream.Path: {
		Header: map[string][]string{"Content-Type": {"application/json"}},
		Body:   body,
	}}
	idx, err := a.Index(ctx, req, src)
	if err != nil {
		b.Fatal(err)
	}
	withheld := map[core.VersionRef]bool{}
	for i, v := range idx.Versions() {
		if i%10 == 0 {
			withheld[v] = true
		}
	}
	view := adapter.View{Base: baseURL, Withheld: func(v core.VersionRef) bool { return withheld[v] }}

	b.Run("Index", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		for b.Loop() {
			if _, err := a.Index(ctx, req, src); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Render", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		for b.Loop() {
			if _, err := idx.Render(view); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("IndexRender", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		for b.Loop() {
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := idx.Render(view); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

const lodashBlock = `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},"versions":{"exact":["4.17.20"]}},"scope":{"kind":"everyone"},"action":"block"}`

// dryRunTraffic records, in the last hour, dave's lodash 4.17.20 and semver 7.6.0 through tok-1,
// and ci-a's lodash 4.17.20 and 4.17.21 through tok-a.
func (f *fixture) dryRunTraffic() {
	f.t.Helper()
	f.accounts("ci-a")
	f.person("dave", "developer")
	dave := core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "tok-1"}
	ciA := core.Consumer{ID: "ci-a", Kind: core.ConsumerService, Credential: "tok-a"}
	at := time.Now().Add(-time.Hour)
	f.record(audit.ArtifactServed, dave, "npm-a", core.NPM, "lodash", "4.17.20", at)
	f.record(audit.ArtifactServed, dave, "npm-a", core.NPM, "semver", "7.6.0", at)
	f.record(audit.ArtifactServed, ciA, "npm-a", core.NPM, "lodash", "4.17.20", at)
	f.record(audit.ArtifactServed, ciA, "npm-a", core.NPM, "lodash", "4.17.21", at)
}

// footprint is the generation, the rule count and the event count, which a dry-run leaves as
// they were.
func (f *fixture) footprint() [3]int {
	f.t.Helper()
	var rules, events int
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		if err := tx.QueryRow(`SELECT count(*) FROM policy_rule`).Scan(&rules); err != nil {
			return err
		}
		return tx.QueryRow(`SELECT count(*) FROM audit_event`).Scan(&events)
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return [3]int{int(f.pol.Current().Gen()), rules, events}
}

// dryRun is a dry-run's answer, decoded.
type dryRun struct {
	Add, Delete *policy.RuleJSON
	Generation  uint64
	Since       time.Time
	Complete    bool
	Coverage    struct{ Decided, Total int }
	Versions    int
	Changed     []struct {
		Before, After string
		Versions      int
	}
	Changes []struct {
		Consumer struct {
			ID         string
			Kind       int
			Credential string
		}
		Repository string
		Package    struct{ Ecosystem, Name string }
		Version    string
		Before     struct{ Effect, Reason, Rule string }
		After      struct{ Effect, Reason, Rule string }
	}
	Skipped []struct{ Entry, Reason string }
}

func (f *fixture) dryRun(body string, header http.Header) dryRun {
	f.t.Helper()
	resp, raw := f.sendRaw("POST", "/api/v1/rules/dry-run", []byte(body), header)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("dry-run %s: %d %s", body, resp.StatusCode, raw)
	}
	var out dryRun
	if err := json.Unmarshal(raw, &out); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// changeLines lists a dry-run's changes as "consumer kind credential package version before
// after rule".
func changeLines(d dryRun) []string {
	var out []string
	for _, c := range d.Changes {
		out = append(out, strings.Join([]string{c.Consumer.ID, string(rune('0' + c.Consumer.Kind)), c.Consumer.Credential, c.Repository,
			c.Package.Ecosystem, c.Package.Name, c.Version, c.Before.Effect + ">" + c.After.Effect, c.After.Reason}, " "))
	}
	return out
}

// TestDryRunRoute: a Security analyst dry-runs a block rule for lodash 4.17.20 and then the
// deletion of the same rule once a Policy admin has written it. Each answer names the rule, the
// generation it compared with, both consumers' changed versions with explain's decisions, and
// the coverage, and nothing is written. The added rule carries the proposal's ID, which the
// after decision names.
func TestDryRunRoute(t *testing.T) {
	f := newFixture(t)
	f.dryRunTraffic()
	analyst := f.signIn("an1", f.person("an1", "security_analyst"), nil)
	before := f.footprint()

	add := f.dryRun(`{"add":`+lodashBlock+`}`, analyst)
	if add.Add == nil || add.Delete != nil || add.Add.ID == "" || add.Add.Author != "an1" || add.Add.Origin != "manual" || add.Add.Action != core.Block {
		t.Fatalf("add: %+v, want the rule stamped as POST /api/v1/rules stamps it, by an1", add.Add)
	}
	if !add.Complete || add.Coverage.Decided != 3 || add.Coverage.Total != 3 || add.Versions != 4 || add.Generation != f.pol.Current().Gen() ||
		len(add.Changed) != 1 || add.Changed[0].Before != "allow" || add.Changed[0].After != "block" || add.Changed[0].Versions != 2 || len(add.Skipped) != 0 {
		t.Errorf("add: %+v, want complete, 3 of 3 consumer-packages, 4 versions, 2 allow to block", add)
	}
	if time.Since(add.Since) < 30*24*time.Hour-time.Minute || time.Since(add.Since) > 30*24*time.Hour+time.Minute {
		t.Errorf("since %v, want 30 days ago", add.Since)
	}
	want := []string{"ci-a 1 tok-a npm-a npm lodash 4.17.20 allow>block rule_block", "dave 2 tok-1 npm-a npm lodash 4.17.20 allow>block rule_block"}
	if got := changeLines(add); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("changes\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range add.Changes {
		if c.After.Rule != string(add.Add.ID) || c.Before.Rule != "" {
			t.Errorf("change %+v: after names rule %q, want the proposal's %s", c, c.After.Rule, add.Add.ID)
		}
	}
	if after := f.footprint(); after != before {
		t.Errorf("the dry-run changed the generation, rules and events %v to %v", before, after)
	}

	id := f.created("POST", "/api/v1/rules", lodashBlock)
	before = f.footprint()
	del := f.dryRun(`{"delete":"`+id+`"}`, analyst)
	want = []string{"ci-a 1 tok-a npm-a npm lodash 4.17.20 block>allow no_findings", "dave 2 tok-1 npm-a npm lodash 4.17.20 block>allow no_findings"}
	if got := changeLines(del); del.Delete == nil || string(del.Delete.ID) != id || del.Add != nil || strings.Join(got, "\n") != strings.Join(want, "\n") ||
		len(del.Changed) != 1 || del.Changed[0].Before != "block" || del.Changed[0].After != "allow" || del.Changed[0].Versions != 2 {
		t.Errorf("delete: %+v\nchanges %q, want rule %s deleted and %q", del, got, id, want)
	}
	if after := f.footprint(); after != before {
		t.Errorf("the dry-run of the delete changed %v to %v", before, after)
	}
}

// TestDryRunRefusals: a proposal is refused as the write that it models would be, and the
// route's body as any route's.
func TestDryRunRefusals(t *testing.T) {
	f := newFixture(t)
	f.person("dave", "developer")
	analyst := f.signIn("an1", f.person("an1", "security_analyst"), nil)
	x, err := f.pol.Exception(context.Background(), policy.ExceptionID(f.approved("dave")))
	if err != nil {
		t.Fatal(err)
	}
	stamped := strings.Replace(lodashBlock, `"action"`, `"origin":"manual","action"`, 1)
	unscoped := strings.Replace(lodashBlock, `"everyone"`, `"consumer"`, 1)
	_, _, postStamped := f.call("POST", "/api/v1/rules", stamped, "")
	_, _, postUnscoped := f.call("POST", "/api/v1/rules", unscoped, "")
	_, _, deleteException := f.call("DELETE", "/api/v1/rules/"+string(x.Rule), "", "")
	before := f.footprint()
	for _, tc := range []struct {
		name, body string
		status     int
		msg        string
	}{
		{"neither", `{}`, 400, "invalid request: give one rule to add or the ID of one rule to delete"},
		{"both", `{"add":` + lodashBlock + `,"delete":"` + string(x.Rule) + `"}`, 400, "invalid request: give one rule to add or the ID of one rule to delete"},
		{"an unknown field", `{"remove":"x"}`, 400, `invalid request body: json: unknown field "remove"`},
		{"a rule with its origin", `{"add":` + stamped + `}`, 400, errorOf(postStamped)},
		{"a rule that POST refuses", `{"add":` + unscoped + `}`, 400, errorOf(postUnscoped)},
		{"an unknown rule", `{"delete":"no-such-rule"}`, 404, `rule "no-such-rule" not found`},
		{"an exception's rule", `{"delete":"` + string(x.Rule) + `"}`, 409, errorOf(deleteException)},
	} {
		resp, body := f.send("POST", "/api/v1/rules/dry-run", tc.body, analyst)
		if resp.StatusCode != tc.status || errorOf(body) != tc.msg || tc.msg == "" {
			t.Errorf("%s: %d %q, want %d %q", tc.name, resp.StatusCode, errorOf(body), tc.status, tc.msg)
		}
	}
	if after := f.footprint(); after != before {
		t.Errorf("a refused dry-run changed %v to %v", before, after)
	}
}

// TestDryRunDeadline: findings reads that outlast a short deadline stop the walk, and the answer
// is 200 with complete false and its coverage. When the rows cannot be read within the deadline,
// no total exists, and the answer is 503.
func TestDryRunDeadline(t *testing.T) {
	f := newFixture(t)
	f.dryRunTraffic()
	analyst := f.signIn("an1", f.person("an1", "security_analyst"), nil)
	mux, _ := newMux(f.db, f.ids, f.pol, f.cache, f.repos, "", nil, readDeadline, time.Second, &kevFeed{})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	f.srv = srv
	f.findings.slow.Store(true)
	d := f.dryRun(`{"add":`+lodashBlock+`}`, analyst)
	if d.Complete || d.Coverage.Decided != 0 || d.Coverage.Total != 3 || d.Versions != 0 || len(d.Changes) != 0 || len(d.Changed) != 0 {
		t.Errorf("with slow findings: %+v, want incomplete, 0 of 3 consumer-packages", d)
	}
	f.findings.slow.Store(false)

	other := storetest.Open(t, testBudget)
	if _, err := audit.New(context.Background(), other, audit.Config{}); err != nil {
		t.Fatal(err)
	}
	defer holdReads(t, other)()
	mux, _ = newMux(other, f.ids, f.pol, f.cache, f.repos, "", nil, readDeadline, 50*time.Millisecond, &kevFeed{})
	srv2 := httptest.NewServer(mux)
	defer srv2.Close()
	f.srv = srv2
	resp, body := f.send("POST", "/api/v1/rules/dry-run", `{"add":`+lodashBlock+`}`, analyst)
	if resp.StatusCode != http.StatusServiceUnavailable || errorOf(body) != "the dry-run did not read its traffic within its 50ms deadline" {
		t.Errorf("with the read pool held: %d %v, want 503", resp.StatusCode, body)
	}
}

// holdReads holds every connection of db's read pool until the returned function is called.
func holdReads(t *testing.T, db *store.DB) func() {
	t.Helper()
	release := make(chan struct{})
	var held, in sync.WaitGroup
	readers := max(4, runtime.GOMAXPROCS(0))
	in.Add(readers)
	for range readers {
		held.Go(func() {
			db.Read(context.Background(), func(store.Tx) error {
				in.Done()
				<-release
				return nil
			})
		})
	}
	in.Wait()
	return func() {
		close(release)
		held.Wait()
	}
}

// TestEffectNames: a dry-run names each effect as explain's decisions do.
func TestEffectNames(t *testing.T) {
	for e := core.EffectAllow; e <= core.EffectBlock; e++ {
		raw, err := decisionJSON(core.Decision{Effect: e})
		if err != nil {
			t.Fatal(err)
		}
		var d struct{ Effect string }
		if err := json.Unmarshal(raw, &d); err != nil || d.Effect != effectNames[e] || d.Effect == "" {
			t.Errorf("effect %d: explain names it %q, the dry-run %q", e, d.Effect, effectNames[e])
		}
	}
}

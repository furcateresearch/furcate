package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const plannerID = "minicpm5-15b-a2.5b"

func teamLab(t *testing.T) *lab {
	l := setup(t)
	cfg := l.c.cfg
	l.c.store.close()
	for i := range cfg.Principals {
		p := &cfg.Principals[i]
		p.Skills = append(p.Skills, "turn", "plan")
		if p.Role == "agent" {
			p.Team = &teamPolicy{Planner: "b", Alias: "model", Model: plannerID, Members: []string{"a", "b"}, Services: []string{"app"}, Turns: 8}
			p.MaxActive, p.TokenBudget = 1, 3072
			other := *p
			other.Name = "other"
			other.ObserverFile = ""
			other.TokenFile = filepath.Join(t.TempDir(), "other")
			l.keys["other"] = "other" + secret
			if err := os.WriteFile(other.TokenFile, []byte(l.keys["other"]), 0600); err != nil {
				t.Fatal(err)
			}
			cfg.Principals = append(cfg.Principals, other)
		}
	}
	l.open(cfg)
	return l
}
func goal() sessionRequest {
	return sessionRequest{ID: "case1", Lead: "a", Goal: "private question", Deadline: 700}
}

func (l *lab) doTurn(w executorConfig, kind string) assignment {
	l.Helper()
	a := l.claim(w.Name)
	if a.Kind != kind || a.Coordination == nil {
		l.Fatalf("unexpected %s", a.Kind)
	}
	if kind == "infer" {
		l.call(w.Name, "confirm", a, 200, nil)
	}
	r := w.execute(context.Background(), http.DefaultClient, a, l.keys[w.Name])
	if r.Outcome != "ok" {
		l.Fatalf("unexpected %s %s", kind, r.Outcome)
	}
	l.call(w.Name, "receipt", r, 200, nil)
	l.call(w.Name, "receipt", r, 200, nil)
	return a
}
func TestCatalogTeamSession(t *testing.T) {
	l := teamLab(t)
	answers := []string{
		`{"action":"delegate","peer":"b","text":"check private service"}`,
		`{"action":"probe","service":"app"}`,
		`{"action":"sum","values":[7,12]}`,
		`{"action":"delegate","peer":"a","text":"verified private result"}`,
		`{"action":"finish","text":"private answer"}`,
		`{"action":"finish","text":"follow up answer"}`,
	}
	var calls atomic.Int32
	var closed atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			fmt.Fprintf(w, `{"state":"active","accepts_work":%t}`, !closed.Load())
		case chat:
			var q completionRequest
			if json.NewDecoder(r.Body).Decode(&q) != nil || q.Model != "catalog-record" || q.PlannerModel != "" || q.Settlement != nil || q.Remote || *q.Template.Thinking || q.Max != 384 {
				t.Error("wrong model routing")
				return
			}
			i := int(calls.Add(1)) - 1
			if i >= len(answers) {
				t.Error("extra inference")
				return
			}
			if i == 4 && !strings.Contains(q.Messages[0].Content, "verified private result") || i == 5 && !strings.Contains(q.Messages[0].Content, "private answer") {
				t.Error("lost context")
			}
			completion(w, q.Model, answers[i], nil)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer backend.Close()
	cfg := config(t, backend.URL)
	cfg.NodeHealth = backend.URL + "/healthz"
	cfg.Model = "model"
	p, err := newPool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Install the resolved binding. The compiled smoke test exercises discovery.
	n := p.nodes[0]
	n.catalogPlanner = true
	n.targets = map[string]string{"model": plannerID}
	n.bindings["model"] = binding{ID: "catalog-record", ModelID: plannerID}
	gateway := httptest.NewServer(p)
	defer gateway.Close()
	a := executorConfig{Name: "a", NodeHealth: cfg.NodeHealth, Teams: map[string]localTeam{"author": {Member: true, Peers: []string{"b"}}}}
	b := executorConfig{Name: "b", NodeHealth: cfg.NodeHealth, Teams: map[string]localTeam{"author": {Member: true, Peers: []string{"a"}, Alias: "model", Model: plannerID}}, Gateway: gateway.URL, GatewayToken: cfg.TokenFile, Models: []string{"model"}, Services: map[string]service{"app": {Health: cfg.NodeHealth}}, Sum: true}
	l.call("author", "sessions", goal(), 201, nil)
	l.call("author", "sessions", goal(), 200, nil)
	l.call("other", "sessions/case1", nil, 404, nil)
	l.call("observer", "sessions", goal(), 403, nil)
	l.call("a", "sessions/case1", nil, 403, nil)
	l.call("author", "tasks", plan{ID: "fake", Kind: "turn"}, 403, nil)
	l.doTurn(a, "turn")
	l.doTurn(b, "infer")
	out := l.doTurn(a, "turn")
	l.c.store.close()
	l.open(l.c.cfg)
	in := l.doTurn(b, "turn")
	if in.Coordination.Note.Peer != "a" || out.Coordination.Note.Text != in.Coordination.Note.Text {
		t.Fatal("delivery mismatch")
	}
	l.doTurn(b, "infer")
	l.doTurn(b, "probe")
	l.doTurn(b, "infer")
	l.doTurn(b, "sum")
	l.doTurn(b, "infer")
	l.doTurn(b, "turn")
	l.doTurn(a, "turn")
	l.doTurn(b, "infer")
	l.doTurn(a, "turn")
	var s session
	l.call("author", "sessions/case1", nil, 200, &s)
	if s.State != "completed" || s.Turns != 5 || s.Events[4].Result != "19" || s.Events[7].Text != "private answer" {
		t.Fatal(s)
	}
	rec := l.request("observer", "sessions/case1", nil)
	if rec.Code != 200 || rec.Header().Get("X-Furcate-Access") != "observe" || strings.Contains(rec.Body.String(), "private") || strings.Contains(rec.Body.String(), `"19"`) {
		t.Fatal(rec.Body)
	}
	msg := map[string]any{"step": s.Step, "text": "more"}
	l.call("author", "sessions/case1/reply", msg, 201, nil)
	l.call("author", "sessions/case1/reply", msg, 409, nil)
	l.doTurn(a, "turn")
	l.doTurn(b, "infer")
	l.doTurn(a, "turn")
	l.call("author", "sessions/case1/reply", msg, 409, nil)
	q := strings.Replace(request, `"model":"local"`, `"model":"model","planner_model":"minicpm-other"`, 1)
	if call(p, q, secret).Code != 403 {
		t.Fatal("planner pin bypass")
	}
	closed.Store(true)
	if call(p, strings.Replace(q, "minicpm-other", plannerID, 1), secret).Code != 503 || calls.Load() != 6 {
		t.Fatal("closed admission bypass")
	}
}

func TestSessionDenials(t *testing.T) {
	for _, bad := range []string{
		`{"action":"restore","service":"app"}`, `{"action":"finish","text":"ok","url":"https://example.test"}`,
		`{"action":"probe","action":"finish","text":"ok"}`, `{"action":"finish","Text":"ok"}`,
		`{"action":"sum","values":[99999999999999]}`, `{"action":"delegate","peer":"a","text":null}`,
		`{"action":"finish","text":"x"} {}`, `{"action":"start","text":"x"}`,
	} {
		if _, ok := parseDecision(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, model := range []string{"fast", "glimmer", "minicpm-glimmer", "other", "example/minicpm/other"} {
		if miniModel(model) {
			t.Fatal(model)
		}
	}
	for _, bad := range []string{`{"action":"delegate","peer":"other","text":"private"}`, `{"action":"probe","service":"unlisted"}`, `{"action":"restore","service":"app"}`} {
		l := teamLab(t)
		l.call("author", "sessions", goal(), 201, nil)
		a := l.claim("a")
		r := l.report(a, "ok")
		l.call("a", "receipt", r, 200, nil)
		b := l.claim("b")
		l.call("b", "confirm", b, 200, nil)
		r = l.report(b, "ok")
		r.Text = bad
		l.call("b", "receipt", r, 409, nil)
		r.MAC = sign(b, r, l.keys["b"])
		l.call("b", "receipt", r, 200, nil)
		var s session
		l.call("author", "sessions/case1", nil, 200, &s)
		if s.State != "denied" || s.Pending != "" {
			t.Fatal(s)
		}
		l.call("a", "claim", true, 204, nil)
		l.call("b", "claim", true, 204, nil)
	}
}
func TestSessionStopAndExpiry(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		l := teamLab(t)
		l.call("author", "sessions", goal(), 201, nil)
		a := l.claim("a")
		l.call("a", "receipt", l.report(a, "ok"), 200, nil)
		b := l.claim("b")
		l.call("b", "confirm", b, 200, nil)
		l.call("author", "sessions/case1/cancel", true, 200, nil)
		want := "cancelled"
		if expiry {
			l.now = b.Until + 1
			want = "uncertain"
		} else {
			r := l.report(b, "ok")
			r.Text = `{"action":"sum","values":[42]}`
			r.MAC = sign(b, r, l.keys["b"])
			l.call("b", "receipt", r, 200, nil)
		}
		var s session
		l.call("author", "sessions/case1", nil, 200, &s)
		if s.State != want || s.Pending != "" {
			t.Fatal(s)
		}
		l.call("a", "claim", true, 204, nil)
	}
}
func TestTeamLocalPolicy(t *testing.T) {
	w := executorConfig{Name: "a", NodeHealth: "http://127.0.0.1:8080/healthz", Teams: map[string]localTeam{"author": {Member: true, Peers: []string{"b"}}}}
	a := assignment{Owner: "a", Kind: "turn", Coordination: &coordination{Author: "author", Session: "one", Note: &decision{Action: "receive", Peer: "b", Text: "private"}}}
	if !w.acceptTurn(a) {
		t.Fatal("valid peer refused")
	}
	a.Coordination.Note.Peer = "c"
	if w.acceptTurn(a) {
		t.Fatal("unknown peer")
	}
	a.Coordination.Note.Peer = "b"
	a.Coordination.Author = "other"
	if w.acceptTurn(a) {
		t.Fatal("unknown team")
	}
	w.NodeHealth = ""
	if w.validateTeams() == nil {
		t.Fatal("unguarded member")
	}
}
func TestSessionClient(t *testing.T) {
	l := teamLab(t)
	server := httptest.NewServer(l.c)
	defer server.Close()
	client := sessionClient{Controller: server.URL}
	for _, p := range l.c.cfg.Principals {
		if p.Name == "author" {
			client.TokenFile = p.TokenFile
		}
	}
	for _, args := range [][]string{{"start", "demo", "a", "700"}, {"status", "demo"}, {"cancel", "demo"}} {
		var buf strings.Builder
		if e := client.run(args, strings.NewReader("private question\n"), &buf); e != nil || !strings.Contains(buf.String(), `"id":"demo"`) {
			t.Fatal(e, buf.String())
		}
	}
	if e := client.run([]string{"status", "../tasks"}, nil, nil); e == nil {
		t.Fatal("unsafe id")
	}
}

func TestRequiredEvidence(t *testing.T) {
	policy := &teamPolicy{Required: []requiredProbe{{Worker: "a", Service: "app"}}}
	s := session{Events: []sessionEvent{{Worker: "b", Action: "probe", Service: "app", Result: "ok"}, {Worker: "a", Action: "receive", Text: "app healthy"}}}
	if len(s.missing(policy)) != 1 {
		t.Fatal("unverified claim")
	}
	if s.queue(nil, snapshot{}, principal{Team: policy}, decision{Action: "finish", Text: "ready"}, 100) != 403 {
		t.Fatal("finish without required evidence")
	}
	s.Events = append(s.Events, sessionEvent{Worker: "a", Action: "probe", Service: "app", Result: "ok"})
	if len(s.missing(policy)) != 0 {
		t.Fatal("verified evidence ignored")
	}
	s.Events = append(s.Events, sessionEvent{Worker: "a", Action: "probe", Service: "app", Result: "failed"})
	if len(s.missing(policy)) != 1 {
		t.Fatal("newer failure ignored")
	}
	s.Events = append(s.Events, sessionEvent{Worker: "a", Action: "probe", Service: "app", Result: "ok"}, sessionEvent{Action: "start"})
	if len(s.missing(policy)) != 1 {
		t.Fatal("stale evidence")
	}
}
func TestTeamLimitsAndPolicyChange(t *testing.T) {
	for _, change := range []bool{false, true} {
		l := teamLab(t)
		for _, p := range l.c.cfg.Principals {
			if p.Name == "author" {
				p.Team.Turns = 1
			}
		}
		l.call("author", "sessions", goal(), 201, nil)
		newGoal := goal()
		newGoal.ID = "another"
		l.call("author", "sessions", newGoal, 429, nil)
		if change {
			for _, p := range l.c.cfg.Principals {
				if p.Name == "author" {
					p.Team.Turns = 2
				}
			}
			l.call("a", "claim", true, 204, nil)
		} else {
			a := l.claim("a")
			l.call("a", "receipt", l.report(a, "ok"), 200, nil)
			b := l.claim("b")
			l.call("b", "confirm", b, 200, nil)
			r := l.report(b, "ok")
			r.Text = `{"action":"sum","values":[7,12]}`
			r.MAC = sign(b, r, l.keys["b"])
			l.call("b", "receipt", r, 200, nil)
			a = l.claim("a")
			l.call("a", "receipt", l.report(a, "ok"), 200, nil)
			l.call("b", "claim", true, 204, nil)
		}
		var s session
		l.call("author", "sessions/case1", nil, 200, &s)
		if change && s.State != "denied" || !change && s.State != "limited" {
			t.Fatal(s.State)
		}
	}
}

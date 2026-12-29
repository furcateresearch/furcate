package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type lab struct {
	*testing.T
	c    *controller
	now  int64
	keys map[string]string
}

func setup(t *testing.T) *lab {
	dir := t.TempDir()
	l := &lab{T: t, now: 100, keys: map[string]string{}}
	cfg := controlConfig{Site: "test", Listen: "127.0.0.1:1234", Database: filepath.Join(dir, "db")}
	for name, role := range map[string]string{"author": "agent", "a": "worker", "b": "worker", "review": "approver"} {
		file := filepath.Join(dir, name)
		l.keys[name] = name + secret
		if e := os.WriteFile(file, []byte(l.keys[name]), 0600); e != nil {
			t.Fatal(e)
		}
		observer := ""
		if role == "agent" {
			observer = filepath.Join(dir, "observer")
			l.keys["observer"] = "observe" + secret
			if e := os.WriteFile(observer, []byte(l.keys["observer"]), 0600); e != nil {
				t.Fatal(e)
			}
		}
		cfg.Principals = append(cfg.Principals, principal{ObserverFile: observer, Name: name, Role: role, TokenFile: file, Skills: []string{"probe", "restore", "infer", "sum"}, Targets: []string{"app", "model"}})
	}
	l.open(cfg)
	t.Cleanup(func() { l.c.store.close() })
	return l
}
func (l *lab) open(cfg controlConfig) {
	c, e := newController(cfg)
	if e != nil {
		l.Fatal(e)
	}
	l.c = c
	c.now = func() time.Time { return time.Unix(l.now, 0) }
}
func (l *lab) request(name, op string, body any) *httptest.ResponseRecorder {
	method := "POST"
	if body == nil {
		method = "GET"
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "/v1/"+op, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+l.keys[name])
	rec := httptest.NewRecorder()
	l.c.ServeHTTP(rec, req)
	return rec
}
func (l *lab) call(name, op string, body any, code int, out any) {
	l.Helper()
	r := l.request(name, op, body)
	if r.Code != code {
		l.Fatalf("%s %s: got %d want %d", name, op, r.Code, code)
	}
	if out != nil && json.Unmarshal(r.Body.Bytes(), out) != nil {
		l.Fatal("invalid reply")
	}
}
func (l *lab) claim(w string) assignment {
	l.Helper()
	var a assignment
	l.call(w, "claim", true, 200, &a)
	return a
}
func (l *lab) report(a assignment, outcome string) receipt {
	r := receipt{ID: a.ID, Index: a.Index, Attempt: a.Attempt, Outcome: outcome}
	for _, v := range a.Values {
		r.Sum += v
	}
	r.MAC = sign(a, r, l.keys[a.Owner])
	return r
}
func TestReassignmentFencingAndRecovery(t *testing.T) {
	l := setup(t)
	b := plan{ID: "first", Kind: "sum", Values: []int64{1, 2, 3, 4}, Agents: []string{"a", "b"}, Deadline: 300}
	l.call("nobody", "tasks", b, 401, nil)
	l.call("a", "tasks", b, 403, nil)
	l.call("author", "tasks", b, 201, nil)
	l.call("author", "tasks", b, 200, nil)
	b.Values[0] = 7
	l.call("author", "tasks", b, 409, nil)
	a := l.claim("a")
	stale := l.report(a, "ok")
	r := l.report(l.claim("b"), "ok")
	bad := r
	bad.MAC = "invalid"
	l.call("b", "receipt", bad, 409, nil)
	bad.Sum++
	bad.MAC = sign(l.c.assignment(&task{Plan: b, Shards: make([]shard, 2)}, &shard{Index: 1, Attempt: 1, Owner: "b", Until: 130}), bad, l.keys["b"])
	l.call("b", "receipt", bad, 409, nil)
	l.call("b", "receipt", r, 200, nil)
	l.now = 131
	next := l.claim("b")
	if next.Attempt != 2 || next.Index != a.Index {
		t.Fatal(next)
	}
	l.call("a", "receipt", stale, 409, nil)
	r = l.report(next, "ok")
	l.call("b", "receipt", r, 200, nil)
	l.c.store.close()
	l.open(l.c.cfg)
	l.call("b", "receipt", r, 200, nil)
	var got task
	l.call("author", "tasks/first", nil, 200, &got)
	if got.State != "completed" || got.Sum != 10 {
		t.Fatal(got)
	}
}
func TestOneClaimAndCancelTree(t *testing.T) {
	l := setup(t)
	b := plan{ID: "x", Kind: "sum", Agents: []string{"a"}, Values: []int64{2}, Deadline: 200}
	for _, id := range []string{"x", "y", "z"} {
		b.ID = id
		l.call("author", "tasks", b, 201, nil)
		b.After = id
	}
	var wg sync.WaitGroup
	winners := make(chan assignment, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := l.request("a", "claim", true)
			if r.Code == 200 {
				var a assignment
				json.Unmarshal(r.Body.Bytes(), &a)
				winners <- a
			} else if r.Code != 204 {
				t.Error(r.Code)
			}
		}()
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatal(len(winners))
	}
	a := <-winners
	if a.ID != "x" {
		t.Fatal(a)
	}
	l.call("author", "tasks/x/cancel", true, 200, nil)
	l.call("a", "receipt", l.report(a, "ok"), 409, nil)
	var got task
	l.call("author", "tasks/z", nil, 200, &got)
	if got.State != "cancelled" {
		t.Fatal(got)
	}
}
func TestRecoveryPolicy(t *testing.T) {
	l := setup(t)
	b := plan{ID: "p", Kind: "probe", Agents: []string{"a"}, Target: "app", Deadline: 400}
	l.call("author", "tasks", b, 201, nil)
	b.ID = "restore"
	b.Kind = "restore"
	b.After = "p"
	b.OnProbeFailure = true
	l.call("author", "tasks", b, 201, nil)
	l.call("author", "tasks/restore/approve", true, 403, nil)
	a := l.claim("a")
	l.call("a", "receipt", l.report(a, "failed"), 200, nil)
	l.call("a", "claim", true, 204, nil)
	l.call("review", "tasks/restore/approve", true, 200, nil)
	a = l.claim("a")
	l.call("author", "tasks/restore/cancel", true, 409, nil)
	l.now = a.Until + 1
	l.call("a", "claim", true, 204, nil)
	b.ID = "other"
	l.call("author", "tasks", b, 409, nil)
	l.call("author", "tasks/restore/resolve", true, 403, nil)
	l.call("review", "tasks/restore/resolve", map[string]string{"reference": "inspection-1"}, 200, nil)
	l.call("author", "tasks", b, 201, nil)
}
func TestRevocation(t *testing.T) {
	l := setup(t)
	b := plan{ID: "repair", Kind: "restore", Agents: []string{"a"}, Target: "app", Deadline: 400}
	l.call("author", "tasks", b, 201, nil)
	l.call("review", "tasks/repair/approve", true, 200, nil)
	cfg := l.c.cfg
	l.c.store.close()
	for i := range cfg.Principals {
		if cfg.Principals[i].Name == "review" {
			cfg.Principals[i].Targets = nil
		}
	}
	l.open(cfg)
	l.call("a", "claim", true, 204, nil)
}
func TestServiceRollback(t *testing.T) {
	t.Parallel()
	s := service{Unit: "lab.service"}
	var calls []string
	action := func(_ context.Context, unit, op string) error { calls = append(calls, op); return nil }
	no := func() bool { return false }
	ctx := context.Background()
	if recoverService(ctx, s, no, func(context.Context, string, string) error { return errors.New("unknown") }) != "failed" {
		t.Fatal("unsafe start")
	}
	if recoverService(ctx, s, no, action) != "rolled_back" || strings.Join(calls, ",") != "inactive,start,stop,inactive" {
		t.Fatal(calls)
	}
}
func TestInferenceWorker(t *testing.T) {
	l := setup(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q completionRequest
		if r.Header.Get("Authorization") != "Bearer "+secret || json.NewDecoder(r.Body).Decode(&q) != nil || q.Mode != "reasoning" || q.Effort != "high" || q.Max != 700 {
			t.Error("wrong credential or budget")
		}
		w.Write([]byte(`{"choices":[{"message":{"content":"yes"}}]}`))
	}))
	defer server.Close()
	b := plan{ID: "gen", Kind: "infer", Target: "model", Prompts: []string{"question"}, Agents: []string{"a"}, Deadline: 400, generation: generation{"reasoning", "high"}, MaxTokens: 700}
	l.call("author", "tasks", b, 201, nil)
	a := l.claim("a")
	key := filepath.Join(t.TempDir(), "token")
	if e := os.WriteFile(key, []byte(secret), 0600); e != nil {
		t.Fatal(e)
	}
	cfg := executorConfig{Gateway: server.URL, GatewayToken: key, Models: []string{"model"}}
	l.call("a", "confirm", a, 200, nil)
	l.call("a", "confirm", a, 409, nil)
	r := cfg.execute(context.Background(), server.Client(), a, l.keys["a"])
	if r.Text != "yes" {
		t.Fatal(r)
	}
	l.call("a", "receipt", r, 200, nil)
}

func TestBudgetAndConfirmation(t *testing.T) {
	l := setup(t)
	for i, p := range l.c.cfg.Principals {
		if p.Name == "author" {
			l.c.cfg.Principals[i].TokenBudget = 1024
		}
	}
	b := plan{ID: "first", Kind: "infer", Target: "model", Prompts: []string{"test"}, Agents: []string{"a"}, Deadline: 400, generation: generation{Mode: "reasoning"}}
	l.call("author", "tasks", b, 201, nil)
	a := l.claim("a")
	fake := a
	fake.Prompt = "different"
	l.call("a", "confirm", fake, 409, nil)
	l.call("b", "confirm", a, 409, nil)
	for i, p := range l.c.cfg.Principals {
		if p.Name == "author" {
			l.c.cfg.Principals[i].Targets = nil
		}
	}
	l.call("a", "confirm", a, 409, nil)
	for i, p := range l.c.cfg.Principals {
		if p.Name == "author" {
			l.c.cfg.Principals[i].Targets = []string{"model"}
		}
	}
	b.ID = "extra"
	l.call("author", "tasks", b, 429, nil)
	l.now = 201
	l.call("author", "tasks", b, 429, nil)
}

func TestObserverCannotDispatchCancelOrReadPayload(t *testing.T) {
	l := setup(t)
	b := plan{ID: "private", Kind: "infer", Target: "model", Prompts: []string{"private question"}, Deadline: 200, Agents: []string{"a"}}
	l.call("observer", "tasks", b, 403, nil)
	l.call("author", "tasks", b, 201, nil)
	l.call("observer", "tasks/private/cancel", true, 403, nil)
	l.call("observer", "tasks/private/approve", true, 403, nil)
	l.call("observer", "claim", true, 403, nil)
	response := l.request("observer", "tasks/private", nil)
	if response.Code != 200 || response.Header().Get("X-Furcate-Access") != "observe" || strings.Contains(response.Body.String(), "private question") {
		t.Fatal("incorrect observer view")
	}
	full := &task{Author: "other", Plan: b, Shards: []shard{{Receipt: &receipt{Text: "private answer", MAC: "private mac", Outcome: "ok"}}}}
	code, _, _ := l.c.act(snapshot{Jobs: map[string]*task{b.ID: full}}, principal{Name: "author", Role: "observer"}, "/v1/tasks/private", "GET", nil, 100)
	if code != 404 {
		t.Fatal("another author's task visible")
	}
	view, _ := json.Marshal(progress(full))
	if bytes.Contains(view, []byte("private ")) || !bytes.Contains(view, []byte("outcome")) {
		t.Fatal("sensitive receipt")
	}
}

func TestRevocationBeforeConfirmation(t *testing.T) {
	for _, name := range []string{"review", "author", "a"} {
		t.Run(name, func(t *testing.T) {
			l := setup(t)
			b := plan{ID: "check", Kind: "probe", Agents: []string{"a"}, Target: "app", Deadline: 400}
			l.call("author", "tasks", b, 201, nil)
			a := l.claim("a")
			l.call("a", "receipt", l.report(a, "failed"), 200, nil)
			b.ID, b.Kind, b.After, b.OnProbeFailure = "recover", "restore", "check", true
			l.call("author", "tasks", b, 201, nil)
			l.call("review", "tasks/recover/approve", true, 200, nil)
			a = l.claim("a")
			for _, p := range l.c.cfg.Principals {
				if p.Name == name {
					if err := os.Remove(p.TokenFile); err != nil {
						t.Fatal(err)
					}
				}
			}
			expected := 409
			if name == "a" {
				expected = 401
			}
			l.call("a", "confirm", a, expected, nil)
			l.call(name, "tasks/recover", nil, 401, nil)
		})
	}
}

func TestLocalSubmissionBurst(t *testing.T) {
	l := setup(t)
	const size = 32
	start := make(chan struct{})
	status := make(chan int, size)
	for i := range size {
		go func() {
			<-start
			b := plan{ID: "burst" + strconv.Itoa(i), Kind: "sum", Values: []int64{1, 2}, Agents: []string{"a", "b"}, Deadline: 300}
			status <- l.request("author", "tasks", b).Code
		}()
	}
	close(start)
	for range size {
		if code := <-status; code != 201 {
			t.Errorf("submit returned %d", code)
		}
	}
	s, err := l.c.store.read(context.Background())
	if err != nil || len(s.Jobs) != size {
		t.Fatalf("persisted %d jobs: %v", len(s.Jobs), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l.c.localTransaction <- struct{}{}
	_, _, err = l.c.transaction(ctx, principal{}, "/v1/claim", "POST", nil)
	<-l.c.localTransaction
	if !errors.Is(err, context.Canceled) {
		t.Fatal("canceled attempt entered ledger")
	}
}

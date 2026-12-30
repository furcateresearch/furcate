package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Reuse the test executable as an isolated protocol peer on all platforms.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[2] == "--advisor" {
		if os.Getenv("TEST_GATEWAY_ONLY") != "" {
			os.Exit(1)
		}
		lines := bufio.NewScanner(os.Stdin)
		for lines.Scan() {
			var q struct {
				Version  int      `json:"version"`
				Model    string   `json:"model"`
				Prompt   string   `json:"prompt"`
				Nodes    []string `json:"allowed_nodes"`
				Max      int      `json:"max_tokens"`
				Remote   bool     `json:"remote"`
				Quote    bool     `json:"quote_only"`
				Signed   bool     `json:"require_signed"`
				Deadline int      `json:"deadline_ms"`
			}
			if !decode(lines.Bytes(), &q) || q.Version != 1 || q.Model != "internal" || len(q.Nodes) != 1 || q.Nodes[0] != "slot" || q.Max < 1 || !q.Signed || q.Deadline < 1 {
				os.Exit(2)
			}
			if q.Quote {
				fmt.Println(`{"version":1,"ok":true,"quote_only":true,"estimate_ms":8}`)
				continue
			}
			if q.Prompt == "slow" {
				time.Sleep(10 * time.Second)
			}
			result := map[string]any{"version": 1, "ok": true, "signed": q.Prompt != "unsigned", "device": "cpu", "text": "local answer", "elapsed_us": 2900, "estimate_ms": 2, "internal": "private-path"}
			if q.Remote {
				result["text"] = "approved peer"
			}
			_ = json.NewEncoder(os.Stdout).Encode(result)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func advisorSettings(t *testing.T) Config {
	t.Helper()
	bin, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	c := config(t)
	plan := filepath.Join(t.TempDir(), "plan")
	if err := os.WriteFile(plan, []byte(`{"test":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	c.Backends = []Backend{{MachineID: "one", MachineSlots: 1, Slots: 1, Praecise: &praeciseConfig{
		Binary: bin, Plan: plan, Model: "internal", Alias: "local", Nodes: []string{"slot"}, Max: 256, Timeout: 3000, Signed: true, Remote: true}}}
	return c
}

func TestAdvisorIsolation(t *testing.T) {
	t.Setenv("TEST_GATEWAY_ONLY", "do not forward")
	cfg := advisorSettings(t)
	p, e := newPool(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer p.closeAdvisors()
	a := p.nodes[0].advisor
	if a.child != nil {
		t.Fatal("preflight retained controller")
	}
	for _, q := range []string{strings.Replace(request, "200", "257", 1), strings.Replace(request, "false", "true", 1), strings.Replace(request, `"temperature":0`, `"temperature":1`, 1), strings.Replace(request, `"test"`, `"test","plan":"override"`, 1)} {
		if call(p, q, secret).Code != 400 {
			t.Fatal("unapproved request")
		}
	}
	if call(p, request, "unknown").Code != 401 || a.child != nil {
		t.Fatal("unauthorized startup")
	}
	w := call(p, request, secret)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "local answer") || strings.Contains(w.Body.String(), "internal") {
		t.Fatal(w.Body.String())
	}
	child := a.child
	w = call(p, strings.Replace(request, `"model"`, `"praecise_remote":true,"model"`, 1), secret)
	if !strings.Contains(w.Body.String(), "approved peer") || a.child != child {
		t.Fatal("opt-in or resident reuse failed")
	}
	r := httptest.NewRequest("GET", "/v1/compute", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	report := httptest.NewRecorder()
	p.ServeHTTP(report, r)
	body := report.Body.String()
	if !strings.Contains(body, `"last_signed":true`) || !strings.Contains(body, `"last_ms":3`) {
		t.Fatal(body)
	}
	for _, s := range []string{"private-path", "internal", "approved peer", "slot", "test"} {
		if strings.Contains(body, s) {
			t.Fatal("private fields leaked")
		}
	}
	if call(p, strings.Replace(request, "test", "unsigned", 1), secret).Code != 503 {
		t.Fatal("unsigned answer accepted")
	}
}

func TestAdvisorPolicyAndDeadline(t *testing.T) {
	c := advisorSettings(t)
	b := c.Backends[0]
	b.Praecise.Signed = false
	if _, e := newPool(c); e == nil {
		t.Fatal("unsigned remote plan")
	}
	b.Praecise.Signed = true
	b.Praecise.Remote = false
	b.Praecise.Timeout = 300
	c.Backends = append(c.Backends, Backend{URL: "http://127.0.0.1:8000", Slots: 1})
	if _, e := newPool(c); e == nil {
		t.Fatal("shared provider alias")
	}
	c.Backends = c.Backends[:1]
	p, e := newPool(c)
	if e != nil {
		t.Fatal(e)
	}
	defer p.closeAdvisors()
	if call(p, strings.Replace(request, `"model"`, `"praecise_remote":true,"model"`, 1), secret).Code != 400 {
		t.Fatal("operator denied remote")
	}
	n := p.nodes[0]
	n.machine.busy = 1
	if call(p, request, secret).Code != 503 {
		t.Fatal("shared slot cap ignored")
	}
	n.machine.busy = 0
	if call(p, strings.Replace(request, "test", "slow", 1), secret).Code != 503 || n.busy != 0 || n.machine.busy != 0 || n.advisor.child != nil {
		t.Fatal("timeout did not release controller and slot")
	}
}

func TestOnePlanPerAdvisor(t *testing.T) {
	cfg := advisorSettings(t)
	b := cfg.Backends[0]
	other := *b.Praecise
	b.Praecise = &other
	other.Alias = "replica"
	cfg.Backends = append(cfg.Backends, b)
	original := other.Plan
	for _, kind := range []string{"same", "copy", "hardlink", "symlink", "directory", "missing", "distinct"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			other.Plan = filepath.Join(dir, "other")
			var err error
			switch kind {
			case "same":
				other.Plan = original
			case "copy":
				err = os.WriteFile(other.Plan, []byte(`{"test":1}`), 0600)
			case "hardlink":
				err = os.Link(original, other.Plan)
			case "symlink":
				if err = os.Symlink(original, other.Plan); err != nil {
					t.Skip(err)
				}
			case "directory":
				other.Plan = dir
			case "distinct":
				err = os.WriteFile(other.Plan, []byte(`{"test":2}`), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			p, err := newPool(cfg)
			if kind != "distinct" {
				if err == nil {
					t.Fatal("plan accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer p.closeAdvisors()
			aliases, total, free, _ := p.capabilities()
			if len(aliases) != 2 || total != 1 || free != 1 {
				t.Fatal("incorrect shared capacity")
			}
		})
	}
}

func TestMixedProvidersShareMachine(t *testing.T) {
	c := advisorSettings(t)
	c.Model = "regular"
	c.Backends = append(c.Backends, Backend{URL: "http://127.0.0.1:8888", Slots: 3, MachineID: "one", MachineSlots: 1})
	p, err := newPool(c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.closeAdvisors()
	if p.nodes[0].machine != p.nodes[1].machine {
		t.Fatal("two reservations")
	}
	p.nodes[1].machine.busy = 1
	_, total, free, _ := p.capabilities()
	if total != 1 || free != 0 {
		t.Fatal("double counted one machine")
	}
	c.Backends[1].MachineSlots = 2
	if _, err := newPool(c); err == nil {
		t.Fatal("conflicting limits accepted")
	}
}

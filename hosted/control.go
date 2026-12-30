package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

type principal struct {
	Team         *teamPolicy `json:"team,omitempty"`
	ObserverFile string      `json:"observer_token_file,omitempty"`
	observer     string
	MaxActive    int      `json:"max_active,omitempty"`
	TokenBudget  int64    `json:"token_budget,omitempty"`
	Name         string   `json:"name"`
	Role         string   `json:"role"`
	TokenFile    string   `json:"token_file"`
	Skills       []string `json:"skills"`
	Targets      []string `json:"targets"`
	key          string
}
type controlConfig struct {
	WorkerListener *workerListener `json:"worker_listener,omitempty"`
	Site           string          `json:"site"`
	Listen         string          `json:"listen"`
	Database       string          `json:"database"`
	Etcd           []string        `json:"etcd"`
	EtcdToken      string          `json:"etcd_token_file"`
	Principals     []principal     `json:"principals"`
}
type controller struct {
	localTransaction chan struct{}
	cfg              controlConfig
	store            *ledger
	now              func() time.Time
	changed          chan struct{}
}
type plan struct {
	Coordination *coordination `json:"coordination,omitempty"`
	generation
	MaxTokens      int      `json:"max_tokens,omitempty"`
	OnProbeFailure bool     `json:"on_probe_failure,omitempty"`
	Prompts        []string `json:"prompts,omitempty"`
	ID             string   `json:"id"`
	Kind           string   `json:"kind"`
	After          string   `json:"after,omitempty"`
	Agents         []string `json:"agents"`
	Target         string   `json:"target,omitempty"`
	Values         []int64  `json:"values,omitempty"`
	Deadline       int64    `json:"deadline"`
}
type shard struct {
	Confirmed bool     `json:"confirmed,omitempty"`
	Index     int      `json:"index"`
	Attempt   int      `json:"attempt"`
	Owner     string   `json:"owner,omitempty"`
	Until     int64    `json:"until,omitempty"`
	Receipt   *receipt `json:"receipt,omitempty"`
}
type task struct {
	Created  int64    `json:"created"`
	Plan     plan     `json:"plan"`
	Author   string   `json:"author"`
	Approval string   `json:"approval,omitempty"`
	State    string   `json:"state"`
	Shards   []shard  `json:"shards"`
	Sum      int64    `json:"sum,omitempty"`
	Events   []string `json:"events"`
}
type assignment struct {
	Coordination *coordination `json:"coordination,omitempty"`
	generation
	MaxTokens int     `json:"max_tokens,omitempty"`
	Prompt    string  `json:"prompt,omitempty"`
	Site      string  `json:"site"`
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Target    string  `json:"target"`
	Values    []int64 `json:"values,omitempty"`
	Index     int     `json:"index"`
	Attempt   int     `json:"attempt"`
	Until     int64   `json:"until"`
	Owner     string  `json:"owner"`
}
type receipt struct {
	Text    string `json:"text,omitempty"`
	ID      string `json:"id"`
	Index   int    `json:"index"`
	Attempt int    `json:"attempt"`
	Sum     int64  `json:"sum"`
	Outcome string `json:"outcome"`
	MAC     string `json:"mac"`
}

func sign(a assignment, r receipt, key string) string {
	r.MAC = ""
	mac := hmac.New(sha256.New, []byte(key))
	json.NewEncoder(mac).Encode([]any{a, r})
	return hex.EncodeToString(mac.Sum(nil))
}
func (c *controller) assignment(t *task, s *shard) assignment {
	p := t.Plan
	a := assignment{Coordination: p.Coordination, Site: c.cfg.Site, ID: p.ID, Kind: p.Kind, Target: p.Target, Index: s.Index, Attempt: s.Attempt, Until: s.Until, Owner: s.Owner}
	if p.Kind == "infer" {
		a.Prompt = p.Prompts[s.Index]
		a.generation = p.generation
		a.MaxTokens = p.MaxTokens
	}
	for i := s.Index; i < len(p.Values); i += len(t.Shards) {
		a.Values = append(a.Values, p.Values[i])
	}
	return a
}
func newController(cfg controlConfig) (*controller, error) {
	if !loopback(cfg.Listen) || len(cfg.Principals) == 0 {
		return nil, errors.New("require numeric loopback listener and principals")
	}
	seen := map[string]bool{}
	keys := map[string]bool{}
	for i := range cfg.Principals {
		p := &cfg.Principals[i]
		key, e := token(p.TokenFile)
		if e != nil {
			return nil, e
		}
		if p.MaxActive < 0 || p.TokenBudget < 0 || !identifier.MatchString(p.Name) || seen[p.Name] || keys[key] || !slices.Contains([]string{"agent", "worker", "approver"}, p.Role) {
			return nil, errors.New("invalid or duplicate principal or credential")
		}
		p.key = key
		seen[p.Name] = true
		keys[key] = true
		p.observer = ""
		if p.ObserverFile != "" {
			p.observer, e = token(p.ObserverFile)
			if p.Role != "agent" || e != nil || keys[p.observer] {
				return nil, errors.New("require a unique observer credential on an agent")
			}
			keys[p.observer] = true
		}
	}
	if err := validateTeams(cfg); err != nil {
		return nil, err
	}
	l, e := openLedger(cfg)
	if e != nil {
		return nil, e
	}
	return &controller{cfg: cfg, store: l, now: time.Now, changed: make(chan struct{}, 1), localTransaction: make(chan struct{}, 1)}, nil
}
func permitted(p principal, kind, target string) bool {
	return slices.Contains(p.Skills, kind) && (target == "" || slices.Contains(p.Targets, target))
}
func (c *controller) validate(p principal, b plan, now int64) bool {
	if !identifier.MatchString(b.ID) || b.Deadline <= now || b.Deadline > now+86400 || len(b.Agents) < 1 || len(b.Agents) > 16 || !permitted(p, b.Kind, b.Target) {
		return false
	}
	if b.OnProbeFailure && (b.Kind != "restore" || b.After == "") {
		return false
	}
	if !b.generation.valid() || b.MaxTokens < 0 || b.MaxTokens > 4096 {
		return false
	}
	if b.Kind != "infer" && (len(b.Prompts) > 0 || b.MaxTokens != 0 || b.generation != (generation{})) {
		return false
	}
	switch b.Kind {
	case "turn":
		if b.Coordination == nil || b.Coordination.Note == nil || len(b.Agents) != 1 || b.Target != "" || len(b.Values) != 0 {
			return false
		}
	case "infer":
		if !identifier.MatchString(b.Target) || len(b.Agents) != len(b.Prompts) || len(b.Values) != 0 {
			return false
		}
		for _, q := range b.Prompts {
			if len(q) < 1 || len(q) > 4096 {
				return false
			}
		}
	case "sum":
		if len(b.Values) < len(b.Agents) || len(b.Values) > 4096 || b.Target != "" {
			return false
		}
		for _, v := range b.Values {
			if v > 1e12 || v < -1e12 {
				return false
			}
		}
	case "probe", "restore":
		if !identifier.MatchString(b.Target) || len(b.Agents) != 1 || len(b.Values) != 0 {
			return false
		}
	default:
		return false
	}
	seen := map[string]bool{}
	for _, name := range b.Agents {
		if seen[name] || !slices.ContainsFunc(c.cfg.Principals, func(a principal) bool { return a.Role == "worker" && a.Name == name && permitted(a, b.Kind, b.Target) }) {
			return false
		}
		seen[name] = true
	}
	return true
}
func terminal(t *task) bool {
	return t.State == "completed" || t.State == "cancelled" || t.State == "failed" || t.State == "uncertain"
}
func (t *task) event(now int64, msg string) {
	t.Events = append(t.Events, fmt.Sprintf("%d %s", now, msg))
}
func remaining(t *task) int {
	size := 1024
	for _, part := range t.Shards {
		if part.Receipt == nil {
			size += 2100
			if t.Plan.Kind == "infer" {
				size += 24576
			}
		}
	}
	return size
}
func expire(s snapshot, now int64) bool {
	changed := false
	for _, t := range s.Jobs {
		if terminal(t) {
			if now > t.Plan.Deadline+86400 && t.State != "uncertain" {
				delete(s.Jobs, t.Plan.ID)
				changed = true
			}
			continue
		}
		for i := range t.Shards {
			sh := &t.Shards[i]
			if sh.Receipt != nil {
				continue
			}
			if sh.Owner != "" && sh.Until <= now {
				t.event(now, "lease expired "+sh.Owner)
				changed = true
				if t.Plan.Kind == "restore" || t.Plan.Kind == "infer" {
					t.State = "uncertain"
					break
				}
				sh.Owner = ""
				if sh.Attempt >= 3 {
					t.State = "failed"
					break
				}
			}
		}
		if !terminal(t) && now >= t.Plan.Deadline {
			t.State = "failed"
			t.event(now, "deadline")
			changed = true
		}
	}
	return cascade(s, now) || changed
}

// A failure handler requires an actual failed probe receipt, never a lost
// worker, timeout, or cancellation. Dependencies are immutable and acyclic.
func ready(parent *task, b plan) bool {
	if parent == nil {
		return false
	}
	if !b.OnProbeFailure {
		return parent.State == "completed"
	}
	return parent.State == "failed" && parent.Shards[0].Receipt != nil && parent.Shards[0].Receipt.Outcome == "failed"
}
func cascade(s snapshot, now int64) bool {
	changed := false
	for _, t := range s.Jobs {
		if terminal(t) || t.State == "running" {
			continue
		}
		for cur := t; cur.Plan.After != ""; {
			parent := s.Jobs[cur.Plan.After]
			if parent == nil || terminal(parent) && !ready(parent, cur.Plan) {
				t.State = "cancelled"
				t.event(now, "dependency unavailable")
				changed = true
				break
			}
			if terminal(parent) {
				break
			}
			cur = parent
		}
	}
	return changed
}

// Cache at most once per principal within one ledger attempt. Discard
// the cache on conflicts and when a waiting claim wakes up.
type authorityChecks map[string]bool

func (c *controller) authorized(cache authorityChecks, name, role string, b plan) bool {
	for _, a := range c.cfg.Principals {
		if a.Role != role || a.Name != name || !permitted(a, b.Kind, b.Target) {
			continue
		}
		if _, ok := cache[name]; !ok {
			cache[name] = currentKey(a.TokenFile, a.key)
		}
		return cache[name]
	}
	return false
}
func (c *controller) claim(s snapshot, p principal, now int64) *assignment {
	ids := []string{}
	checked := authorityChecks{}
	for id, t := range s.Jobs {
		if terminal(t) || t.State == "approval" {
			continue
		}
		for _, sh := range t.Shards {
			if sh.Owner == p.Name && sh.Receipt == nil {
				return nil
			}
		}
		if !c.authorized(checked, t.Author, "agent", t.Plan) || t.Plan.Kind == "restore" && !c.authorized(checked, t.Approval, "approver", t.Plan) {
			continue
		}
		if !slices.Contains(t.Plan.Agents, p.Name) || !permitted(p, t.Plan.Kind, t.Plan.Target) {
			continue
		}
		if t.Plan.After != "" {
			parent := s.Jobs[t.Plan.After]
			if !ready(parent, t.Plan) {
				continue
			}
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := s.Jobs[ids[i]], s.Jobs[ids[j]]
		if a.Plan.Deadline == b.Plan.Deadline {
			return ids[i] < ids[j]
		}
		return a.Plan.Deadline < b.Plan.Deadline
	})
	for _, id := range ids {
		t := s.Jobs[id]
		for i := range t.Shards {
			sh := &t.Shards[i]
			if sh.Receipt != nil || sh.Owner != "" {
				continue
			}
			if sh.Attempt == 0 && t.Plan.Agents[i] != p.Name && now < t.Created+12 {
				continue
			}
			sh.Attempt++
			sh.Owner = p.Name
			sh.Until = min(now+30, t.Plan.Deadline)
			if t.Plan.Kind == "infer" {
				sh.Until = min(now+100, t.Plan.Deadline)
			}
			t.State = "running"
			t.event(now, fmt.Sprintf("assigned %s %d/%d", p.Name, i, sh.Attempt))
			a := c.assignment(t, sh)
			return &a
		}
	}
	return nil
}
func (t *task) complete(c *controller, p principal, r receipt, now int64) bool {
	if r.Index < 0 || r.Index >= len(t.Shards) {
		return false
	}
	sh := &t.Shards[r.Index]
	if sh.Owner != p.Name || sh.Attempt != r.Attempt || !permitted(p, t.Plan.Kind, t.Plan.Target) {
		return false
	}
	if sh.Receipt != nil {
		return *sh.Receipt == r
	}
	if (t.Plan.Kind == "restore" || t.Plan.Kind == "infer") && !sh.Confirmed {
		return false
	}
	if terminal(t) || sh.Until <= now {
		return false
	}
	a := c.assignment(t, sh)
	if !hmac.Equal([]byte(r.MAC), []byte(sign(a, r, p.key))) {
		return false
	}
	if (t.Plan.Kind != "infer" || r.Outcome != "ok") && r.Text != "" {
		return false
	}
	if r.Outcome == "ok" && t.Plan.Kind == "infer" && (len(r.Text) == 0 || len(r.Text) > 4096) {
		return false
	}
	if r.Outcome != "ok" && (r.Sum != 0 || r.Outcome == "rolled_back" && t.Plan.Kind != "restore") {
		return false
	}
	if r.Outcome == "ok" {
		var want int64
		for _, v := range a.Values {
			want += v
		}
		if r.Sum != want {
			return false
		}
	} else if r.Outcome != "failed" && r.Outcome != "rolled_back" && r.Outcome != "uncertain" {
		return false
	}
	sh.Receipt = &r
	t.event(now, fmt.Sprintf("%s %d %s", p.Name, r.Index, r.Outcome))
	if r.Outcome != "ok" {
		t.State = "failed"
		if r.Outcome == "uncertain" || t.Plan.Kind == "infer" && slices.ContainsFunc(t.Shards, func(sh shard) bool { return sh.Owner != "" && sh.Receipt == nil }) {
			t.State = "uncertain"
		}
		return true
	}
	t.Sum += r.Sum
	if !slices.ContainsFunc(t.Shards, func(s shard) bool { return s.Receipt == nil }) {
		t.State = "completed"
	}
	return true
}
func decode(raw []byte, x any) bool {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	return d.Decode(x) == nil && d.Decode(new(any)) == io.EOF
}

// Reserve the full maximum across all prompts at acceptance. Retained
// reservations include cancelled and uncertain tasks so retries cannot reset a budget.
func (b plan) cost() int64 {
	if b.Kind != "infer" {
		return 0
	}
	return int64(b.generation.budget(b.MaxTokens)) * int64(len(b.Prompts))
}
func withinBudget(s snapshot, p principal, b plan) bool {
	active := 1
	tokens := b.cost()
	for _, t := range s.Jobs {
		if t.Author != p.Name {
			continue
		}
		if !terminal(t) {
			active++
		}
		tokens += t.Plan.cost()
	}
	return (p.MaxActive == 0 || active <= p.MaxActive) && (p.TokenBudget == 0 || tokens <= p.TokenBudget)
}

// Observers see progress for one author. Construct a new view so that
// newly added inputs and receipt fields remain private by default.
func progress(t *task) any {
	b := t.Plan
	shards := make([]map[string]any, 0, len(t.Shards))
	for _, sh := range t.Shards {
		row := map[string]any{"owner": sh.Owner, "attempt": sh.Attempt, "confirmed": sh.Confirmed, "until": sh.Until}
		if sh.Receipt != nil {
			row["receipt"] = map[string]string{"outcome": sh.Receipt.Outcome}
		}
		shards = append(shards, row)
	}
	v := map[string]any{"author": t.Author, "approval": t.Approval, "state": t.State, "shards": shards,
		"plan": map[string]any{"id": b.ID, "kind": b.Kind, "target": b.Target, "after": b.After, "deadline": b.Deadline}}
	if b.Coordination == nil && b.Kind == "sum" && t.State == "completed" {
		v["sum"] = t.Sum
	}
	return v
}

func (c *controller) act(s snapshot, p principal, path, method string, raw []byte, now int64) (int, any, bool) {
	if path == "/v1/sessions" || strings.HasPrefix(path, "/v1/sessions/") {
		return c.sessionAPI(s, p, path, method, raw, now)
	}
	if path == "/v1/tasks" && method == "POST" && p.Role == "agent" {
		var b plan
		if !decode(raw, &b) || !identifier.MatchString(b.ID) {
			return 400, nil, false
		}
		if p.Team != nil || b.Coordination != nil || b.Kind == "turn" || internalTaskID.MatchString(b.ID) {
			return 403, nil, false
		}
		if old := s.Jobs[b.ID]; old != nil {
			x, _ := json.Marshal(old.Plan)
			y, _ := json.Marshal(b)
			if old.Author == p.Name && string(x) == string(y) {
				return 200, old, false
			}
			return 409, nil, false
		}
		return c.submit(s, p, b, now)
	}
	if path == "/v1/claim" && method == "POST" && p.Role == "worker" {
		if a := c.claim(s, p, now); a != nil {
			return 200, a, true
		}
		return 204, nil, false
	}
	if path == "/v1/confirm" && method == "POST" && p.Role == "worker" {
		var a assignment
		if !decode(raw, &a) {
			return 400, nil, false
		}
		t := s.Jobs[a.ID]
		if t == nil || t.State != "running" || a.Index < 0 || a.Index >= len(t.Shards) {
			return 409, nil, false
		}
		sh := &t.Shards[a.Index]
		checked := authorityChecks{}
		if sh.Owner != p.Name || sh.Receipt != nil || sh.Until <= now || sh.Confirmed || !permitted(p, t.Plan.Kind, t.Plan.Target) || !c.authorized(checked, t.Author, "agent", t.Plan) || t.Plan.Kind == "restore" && !c.authorized(checked, t.Approval, "approver", t.Plan) {
			return 409, nil, false
		}
		expected, _ := json.Marshal(c.assignment(t, sh))
		got, _ := json.Marshal(a)
		if string(expected) != string(got) {
			return 409, nil, false
		}
		sh.Confirmed = true
		t.event(now, "confirmed "+p.Name)
		return 200, map[string]bool{"confirmed": true}, true
	}
	if path == "/v1/receipt" && method == "POST" && p.Role == "worker" {
		var r receipt
		if !decode(raw, &r) {
			return 400, nil, false
		}
		t := s.Jobs[r.ID]
		if t == nil || !t.complete(c, p, r, now) {
			return 409, nil, false
		}
		return 200, map[string]string{"state": t.State}, true
	}
	if !strings.HasPrefix(path, "/v1/tasks/") {
		return 403, nil, false
	}
	id, op, _ := strings.Cut(strings.TrimPrefix(path, "/v1/tasks/"), "/")
	t := s.Jobs[id]
	if t == nil {
		return 404, nil, false
	}
	if p.Role == "observer" {
		if t.Author != p.Name || method != "GET" || op != "" {
			return 404, nil, false
		}
		return 200, progress(t), false
	}
	owner := t.Author == p.Name && p.Role == "agent"
	reviewer := p.Role == "approver" && permitted(p, t.Plan.Kind, t.Plan.Target)
	if t.Plan.Coordination != nil && reviewer && method == "GET" && op == "" {
		return 200, progress(t), false
	}
	if t.Plan.Coordination != nil && !(reviewer && op == "resolve") {
		return 404, nil, false
	}
	if method == "GET" && op == "" && (owner || reviewer) {
		return 200, t, false
	}
	if method == "POST" && op == "approve" && reviewer && t.State == "approval" {
		t.Approval = p.Name
		t.State = "queued"
		t.event(now, "approved "+p.Name)
		return 200, t, true
	}
	if method == "POST" && op == "resolve" && reviewer && t.State == "uncertain" {
		// A human has checked the actual effect. Never infer success or replay it.
		var resolution struct {
			Reference string `json:"reference"`
		}
		if !decode(raw, &resolution) || !identifier.MatchString(resolution.Reference) {
			return 400, nil, false
		}
		for _, sh := range t.Shards {
			if sh.Receipt == nil && sh.Until > now {
				return 409, nil, false
			}
		}
		t.State = "failed"
		t.event(now, "reconciled "+p.Name+" "+resolution.Reference)
		return 200, t, true
	}
	if method == "POST" && op == "cancel" && (owner || reviewer) && !terminal(t) {
		if (t.Plan.Kind == "restore" || t.Plan.Kind == "infer") && t.State == "running" {
			return 409, nil, false
		}
		t.State = "cancelled"
		t.event(now, "cancelled "+p.Name)
		return 200, t, true
	}
	return 403, nil, false
}
func (c *controller) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if len(r.Header.Values("Authorization")) != 1 {
		fail(w, 401, "unauthorized")
		return
	}
	var p principal
	for _, a := range c.cfg.Principals {
		if a.observer != "" && hmac.Equal([]byte("Bearer "+a.observer), []byte(r.Header.Get("Authorization"))) {
			p = a
			p.Role = "observer"
			p.TokenFile, p.key = a.ObserverFile, a.observer
		}
		if hmac.Equal([]byte("Bearer "+a.key), []byte(r.Header.Get("Authorization"))) {
			p = a
		}
	}
	if p.Role == "observer" {
		if r.Method != "GET" || (!strings.HasPrefix(r.URL.Path, "/v1/tasks/") && !strings.HasPrefix(r.URL.Path, "/v1/sessions/")) {
			fail(w, 403, "read only")
			return
		}
		w.Header().Set("X-Furcate-Access", "observe")
	}
	if p.Name == "" {
		fail(w, 401, "unauthorized")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 96<<10))
	if e != nil {
		fail(w, 413, "request too large")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 13*time.Second)
	defer cancel()
	wait := r.URL.Path == "/v1/claim" && r.URL.Query().Get("wait") == "1"
	for attempt := 0; attempt < 12; attempt++ {
		code, v, e := c.transaction(ctx, p, r.URL.Path, r.Method, raw)
		if errors.Is(e, conflict) {
			continue
		}
		if e != nil {
			break
		}
		if code == 401 {
			fail(w, 401, "unauthorized")
			return
		}
		if code == 204 && wait {
			wait = false
			select {
			case <-c.changed:
				continue
			case <-time.After(9 * time.Second):
				continue
			case <-ctx.Done():
				return
			}
		}
		w.WriteHeader(code)
		if v != nil {
			json.NewEncoder(w).Encode(v)
		}
		return
	}
	fail(w, 503, "state unavailable, retry using the same task id")
}

// A local bbolt site has a single controller. Serialize its read/modify/commit
// attempts to avoid wasting the retry budget on stale snapshots. Never hold
// the gate across a claim wait or a client read/write. Replicas use etcd CAS.
func (c *controller) transaction(ctx context.Context, p principal, path, method string, raw []byte) (int, any, error) {
	if c.store.db != nil {
		select {
		case c.localTransaction <- struct{}{}:
			defer func() { <-c.localTransaction }()
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	if !currentKey(p.TokenFile, p.key) {
		return 401, nil, nil
	}
	s, e := c.store.read(ctx)
	if e != nil {
		return 0, nil, e
	}
	now := c.now().Unix()
	expired := expire(s, now)
	expired = c.progressSessions(s, now) || expired
	code, v, changed := c.act(s, p, path, method, raw, now)
	if changed {
		cascade(s, now)
		c.progressSessions(s, now)
	}
	if changed || expired {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		if e = c.store.commit(ctx, s); e != nil {
			return 0, nil, e
		}
		select {
		case c.changed <- struct{}{}:
		default:
		}
	}
	return code, v, nil
}

func (c *controller) submit(s snapshot, p principal, b plan, now int64) (int, any, bool) {
	if s.Jobs[b.ID] != nil {
		return 409, nil, false
	}
	if !c.validate(p, b, now) {
		return 403, nil, false
	}
	if !withinBudget(s, p, b) {
		return 429, nil, false
	}
	if b.After != "" {
		parent := s.Jobs[b.After]
		if parent == nil || parent.Plan.Coordination != nil || parent.Author != p.Name || b.OnProbeFailure && (parent.Plan.Kind != "probe" || parent.Plan.Target != b.Target || !slices.Equal(parent.Plan.Agents, b.Agents)) {
			return 403, nil, false
		}
	}
	if b.After != "" {
		for depth, cur := 0, s.Jobs[b.After]; cur != nil; depth, cur = depth+1, s.Jobs[cur.Plan.After] {
			if depth >= 16 {
				return 400, nil, false
			}
		}
	}
	t := &task{Created: now, Plan: b, Author: p.Name, State: "queued"}
	if b.Kind == "restore" {
		for _, other := range s.Jobs {
			if other.Plan.Kind == "restore" && other.Plan.Target == b.Target && (!terminal(other) || other.State == "uncertain") {
				return 409, nil, false
			}
		}
		t.State = "approval"
	}
	for i := range b.Agents {
		t.Shards = append(t.Shards, shard{Index: i})
	}
	t.event(now, "submitted "+p.Name)
	encoded, _ := json.Marshal(s)
	requested, _ := json.Marshal(b)
	reserve := len(encoded) + len(requested) + 4096
	for _, job := range s.Jobs {
		if !terminal(job) {
			reserve += remaining(job)
		}
	}
	if reserve+remaining(t) > 700*1024 {
		return 507, nil, false
	}
	s.Jobs[b.ID] = t
	return 201, t, true
}

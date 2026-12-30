// Furcate hosted inference worker. No administrative privileges, inbound shell,
// filesystem tools, remote job scripts or implicit external model endpoints.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const chat = "/v1/chat/completions"
const limit = 2 << 20

type Backend struct {
	Praecise        *praeciseConfig   `json:"praecise,omitempty"`
	MachineID       string            `json:"machine_id,omitempty"`
	MachineSlots    int               `json:"machine_slots,omitempty"`
	JobCancel       bool              `json:"allow_job_cancel"`
	SettlementRoute string            `json:"settlement_route"`
	CLI             string            `json:"tenzro_cli"`
	JobRoute        string            `json:"job_route"`
	JobTimeout      int               `json:"max_job_seconds"`
	TenzroModels    map[string]string `json:"tenzro_models"`
	IpnopsModels    map[string]string `json:"ipnops_models"`
	PoolID          string            `json:"ipnops_pool"`
	Kinds           []string          `json:"kinds"`
	Inventory       bool              `json:"worker_inventory"`
	TenzroModel     string            `json:"tenzro_model"`
	Auth            string            `json:"auth"`
	URL             string            `json:"url"`
	TokenFile       string            `json:"token_file"`
	Slots           int               `json:"slots"`
}
type Config struct {
	NodeHealth   string    `json:"node_health,omitempty"`
	Refresh      int       `json:"catalog_refresh_seconds,omitempty"`
	Partial      bool      `json:"allow_partial_start,omitempty"`
	ObserverFile string    `json:"observer_token_file,omitempty"`
	Listen       string    `json:"listen"`
	TokenFile    string    `json:"token_file"`
	Model        string    `json:"model"`
	Backends     []Backend `json:"backends"`
}
type worker struct {
	catalogPlanner                 bool
	advisor                        *advisor
	machine                        *machine
	targets                        map[string]string
	refreshing                     chan struct{}
	expires                        time.Time
	jobCancel                      bool
	settlementRoute                string
	cli                            string
	jobRoute                       string
	jobTimeout                     int
	auth, origin, provider, poolID string
	inventory                      bool
	kinds                          []string
	bindings                       map[string]binding
	endpoint, token                string
	slots, busy                    int
	retryAfter                     time.Time
}
type pool struct {
	nodeHealth              string
	tokenFile, observerFile string
	interval                time.Duration
	observer                string
	mu                      sync.Mutex
	nodes                   []*worker
	aliases                 []string
	next                    int
	model, token            string
	client                  *http.Client
}

func loopback(addr string) bool {
	h, _, e := net.SplitHostPort(addr)
	return e == nil && net.ParseIP(h).IsLoopback()
}
func token(path string) (string, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return "", e
	}
	s := strings.TrimSpace(string(b))
	if len(s) < 32 || strings.ContainsAny(s, " \r\n\t") {
		return "", errors.New("expected a token of at least 32 characters without whitespace")
	}
	return s, nil
}

// Revocation is fail closed. Rotation never grants a replacement token
// authority until the operator explicitly restarts with a validated config.
func currentKey(file, expected string) bool {
	got, err := token(file)
	return err == nil && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// Every provider on the same machine shares one reservation counter.
func capacity(machines map[string]*machine, b Backend) (*machine, error) {
	if b.Praecise == nil && b.MachineID == "" && b.MachineSlots == 0 {
		return nil, nil
	}
	if !identifier.MatchString(b.MachineID) || b.MachineSlots < 1 || b.MachineSlots > 64 {
		return nil, errors.New("require machine_id and machine_slots in 1..64")
	}
	m := machines[b.MachineID]
	if m == nil {
		m = &machine{limit: b.MachineSlots}
		machines[b.MachineID] = m
	} else if m.limit != b.MachineSlots {
		return nil, errors.New("inconsistent machine capacity")
	}
	return m, nil
}

// Compare sockets without resolving DNS or changing the origin used for TLS.
func socketKey(host, port string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
	}
	if number, err := strconv.ParseUint(port, 10, 16); err == nil {
		port = strconv.FormatUint(number, 10)
	}
	return net.JoinHostPort(host, port)
}

func newPool(c Config) (*pool, error) {
	if !loopback(c.Listen) || c.Model == "" || len(c.Backends) == 0 {
		return nil, errors.New("require a loopback listen address, a model and at least one backend")
	}
	key, e := token(c.TokenFile)
	if e != nil {
		return nil, e
	}
	if !nodeHealthURL(c.NodeHealth) {
		return nil, errors.New("node health must be numeric loopback /healthz")
	}
	p := &pool{nodeHealth: c.NodeHealth, tokenFile: c.TokenFile, observerFile: c.ObserverFile, model: c.Model, token: key, client: &http.Client{Timeout: 17 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 8}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if c.ObserverFile != "" {
		p.observer, e = token(c.ObserverFile)
		if e != nil || p.observer == key {
			return nil, errors.New("require a separate gateway observer credential")
		}
	}
	if (c.Refresh != 0 && (c.Refresh < 5 || c.Refresh > 3600)) || (c.Partial && c.Refresh == 0) {
		return nil, errors.New("partial startup requires catalog refresh, range 5..3600 seconds")
	}
	p.interval = time.Duration(c.Refresh) * time.Second
	machines := map[string]*machine{}
	seen := map[string]bool{}
	routes := map[string]bool{}
	plans := map[[32]byte]bool{}
	listenHost, listenPort, _ := net.SplitHostPort(c.Listen)
	listener := socketKey(listenHost, listenPort)
	for _, b := range c.Backends {
		m, err := capacity(machines, b)
		if err != nil {
			return nil, err
		}
		if b.Praecise != nil {
			a, err := newAdvisor(b)
			if err != nil {
				return nil, err
			}
			digest, err := planDigest(a.cfg.Plan)
			if err != nil {
				return nil, err
			}
			if plans[digest] {
				return nil, errors.New("duplicate Praecise plan")
			}
			plans[digest] = true
			alias := a.cfg.Alias
			p.aliases = append(p.aliases, alias)
			p.nodes = append(p.nodes, &worker{provider: "praecise", advisor: a, machine: m, slots: 1, bindings: map[string]binding{alias: {ID: a.cfg.Model, Limit: a.cfg.Max}}})
			continue
		}
		u, e := url.Parse(b.URL)
		if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || b.Slots < 1 || b.Slots > 64 {
			return nil, errors.New("invalid or duplicate backend or slots outside 1..64")
		}
		local := loopback(u.Host)
		if u.Scheme != "https" && !(local && u.Scheme == "http") {
			return nil, errors.New("remote backends require HTTPS")
		}
		port := u.Port()
		if port == "" && u.Scheme == "https" && !strings.HasSuffix(u.Host, ":") {
			port = "443"
		}
		if value, err := strconv.ParseUint(port, 10, 16); err != nil || value == 0 {
			return nil, errors.New("invalid backend port")
		}
		keySocket := socketKey(u.Hostname(), port)
		if seen[keySocket] || keySocket == listener {
			return nil, errors.New("duplicate backend or gateway listener")
		}
		w := &worker{endpoint: u.Scheme + "://" + u.Host + chat, slots: b.Slots, machine: m}
		if b.TokenFile != "" {
			w.token, e = token(b.TokenFile)
			if e != nil {
				return nil, e
			}
		} else if !local {
			return nil, errors.New("remote backend requires a token")
		}
		switch b.Auth {
		case "", "bearer":
		case "tenzro-session":
			if !local || !filepath.IsAbs(b.CLI) || w.token != "" || (b.TenzroModel == "" && len(b.TenzroModels) == 0) {
				return nil, errors.New("tenzro-session needs a loopback model server, an absolute CLI path and no token file")
			}
			w.cli = b.CLI
		case "tenzro-key":
			if (b.TenzroModel == "" && len(b.TenzroModels) == 0) || w.token == "" {
				return nil, errors.New("tenzro-key requires tenzro_model and token_file")
			}
		default:
			return nil, errors.New("unknown backend auth")
		}
		if w.token == key || (w.token != "" && w.token == p.observer) {
			return nil, errors.New("upstream and worker credentials must be distinct")
		}
		w.auth = b.Auth
		w.origin = u.Scheme + "://" + u.Host
		w.bindings = map[string]binding{}
		w.provider = "openai"
		if b.TenzroModel != "" {
			if len(b.TenzroModels) > 0 {
				return nil, errors.New("choose tenzro_model or tenzro_models")
			}
			b.TenzroModels = map[string]string{c.Model: b.TenzroModel}
		}
		targets := b.TenzroModels
		if len(b.IpnopsModels) > 0 || b.PoolID != "" {
			if len(targets) > 0 || w.token == "" {
				return nil, errors.New("Ipnops requires a distinct bearer backend")
			}
			if b.PoolID != "" && (!identifier.MatchString(b.PoolID) || len(b.Kinds) == 0) {
				return nil, errors.New("Ipnops pool requires an id and allowed kinds")
			}
			w.provider = "ipnops"
			w.endpoint = w.origin + "/endpoint/chat/completions"
			targets = b.IpnopsModels
			w.poolID, w.kinds, w.inventory = b.PoolID, b.Kinds, b.Inventory
		} else if len(targets) > 0 {
			w.provider = "tenzro"
			w.catalogPlanner = true
		}
		if b.SettlementRoute != "" {
			if w.provider != "tenzro" || !identifier.MatchString(b.SettlementRoute) || slices.ContainsFunc(p.nodes, func(x *worker) bool { return x.settlementRoute == b.SettlementRoute }) {
				return nil, errors.New("require unique Tenzro settlement routes")
			}
			w.settlementRoute = b.SettlementRoute
		}
		if w.provider == "openai" {
			w.bindings[c.Model] = binding{ID: c.Model}
			targets = map[string]string{c.Model: c.Model}
		} else {
			w.targets = targets
		}
		for alias, target := range targets {
			if strings.TrimSpace(alias) == "" || strings.TrimSpace(target) == "" {
				return nil, errors.New("empty model binding")
			}
			if !slices.Contains(p.aliases, alias) {
				p.aliases = append(p.aliases, alias)
			}
		}
		if b.JobCancel && b.JobRoute == "" {
			return nil, errors.New("cancellation requires job route")
		}
		if b.JobRoute != "" {
			w.jobCancel = b.JobCancel
			if b.PoolID == "" || b.PoolID == "ipnops" || !identifier.MatchString(b.JobRoute) || routes[b.JobRoute] || b.JobTimeout < 1 {
				return nil, errors.New("job forwarding requires a unique route, private pool and positive time limit")
			}
			w.jobRoute, w.jobTimeout = b.JobRoute, b.JobTimeout
			routes[b.JobRoute] = true
		}
		seen[keySocket] = true
		p.nodes = append(p.nodes, w)
	}
	for _, n := range p.nodes {
		if n.advisor == nil {
			continue
		}
		alias := n.advisor.cfg.Alias
		for _, other := range p.nodes {
			if other == n {
				continue
			}
			_, bound := other.bindings[alias]
			if bound || other.targets[alias] != "" {
				return nil, errors.New("Praecise aliases must be exclusive")
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := n.advisor.exchange(ctx, "probe", 1, n.advisor.cfg.Remote, true)
		cancel()
		n.advisor.stop()
		if err != nil {
			return nil, errors.New("Praecise plan failed preflight")
		}
	}
	for _, w := range p.nodes {
		if len(w.targets) == 0 {
			continue
		}
		var err error
		w.bindings, err = w.discover(context.Background(), p.client)
		if err != nil && !c.Partial {
			return nil, err
		}
		if p.interval > 0 {
			w.expires = time.Now().Add(p.interval)
		}
	}
	if c.Partial {
		if aliases, _, _, _ := p.capabilities(); len(aliases) == 0 {
			return nil, errors.New("partial startup requires a usable model")
		}
	}
	slices.Sort(p.aliases)
	return p, nil
}

// Reserve under the same lock as selection. Rotate ties and respect different
// worker capacities. A failed request is never replayed to another machine.
func (p *pool) acquire(now time.Time, alias string, tokens int) *worker {
	w, _, _ := p.reserve(now, alias, tokens, "")
	return w
}
func (p *pool) reserve(now time.Time, alias string, tokens int, route string) (*worker, binding, bool) {
	eligible := false
	p.mu.Lock()
	defer p.mu.Unlock()
	var best *worker
	idx := 0
	for i := range p.nodes {
		j := (i + p.next) % len(p.nodes)
		w := p.nodes[j]
		if route != "" && w.settlementRoute != route {
			continue
		}
		if !w.active(now) {
			if w.targets[alias] != "" {
				eligible = true
			}
			continue
		}
		b, ok := w.bindings[alias]
		if !ok || (b.Limit > 0 && tokens > b.Limit) {
			continue
		}
		eligible = true
		if (w.machine != nil && w.machine.busy >= w.machine.limit) || w.busy >= w.slots || now.Before(w.retryAfter) {
			continue
		}
		if best == nil || w.busy*best.slots < best.busy*w.slots {
			best = w
			idx = j
		}
	}
	if best != nil {
		best.busy++
		if best.machine != nil {
			best.machine.busy++
		}
		p.next = (idx + 1) % len(p.nodes)
		return best, best.bindings[alias], true
	}
	return nil, binding{}, eligible
}
func (p *pool) release(w *worker, failed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.busy--
	if w.machine != nil {
		w.machine.busy--
	}
	if failed {
		w.retryAfter = time.Now().Add(10 * time.Second)
	}
}
func fail(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": msg}})
}
func (p *pool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if len(r.Header.Values("Authorization")) != 1 {
		fail(w, 401, "unauthorized")
		return
	}
	auth := []byte(r.Header.Get("Authorization"))
	if p.observer != "" && subtle.ConstantTimeCompare(auth, []byte("Bearer "+p.observer)) == 1 && currentKey(p.observerFile, p.observer) {
		path := r.URL.Path
		if r.Method != "GET" || !(path == "/v1/compute" || path == "/v1/capabilities" || path == "/v1/models" || strings.HasPrefix(path, "/v1/jobs/")) {
			fail(w, 403, "read only")
			return
		}
		w.Header().Set("X-Furcate-Access", "observe")
	} else if subtle.ConstantTimeCompare(auth, []byte("Bearer "+p.token)) != 1 || !currentKey(p.tokenFile, p.token) {
		fail(w, 401, "unauthorized")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/jobs/") {
		if r.Method == "POST" && !strings.HasSuffix(r.URL.Path, "/cancel") && !admits(r.Context(), p.client, p.nodeHealth) {
			fail(w, 503, "node unavailable")
			return
		}
		p.job(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v1/compute" {
		p.refresh("")
		json.NewEncoder(w).Encode(map[string]any{"providers": p.capacity(r.Context())})
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v1/models" {
		p.refresh("")
		aliases, _, _, _ := p.capabilities()
		if !admits(r.Context(), p.client, p.nodeHealth) {
			aliases = []string{}
		}
		models := []map[string]string{}
		for _, alias := range aliases {
			models = append(models, map[string]string{"id": alias, "object": "model", "owned_by": "furcate"})
		}
		json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": models})
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v1/capabilities" {
		p.refresh("")
		aliases, total, free, unavailable := p.capabilities()
		allowed := admits(r.Context(), p.client, p.nodeHealth)
		if !allowed {
			free = 0
			aliases = []string{}
		}
		json.NewEncoder(w).Encode(map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "models": aliases, "unavailable_catalogs": unavailable, "slots": total, "available_slots": free, "admission_open": allowed, "operations": []string{chat}, "host_control": false})
		return
	}
	if r.Method != "POST" || r.URL.Path != chat {
		fail(w, 404, "unsupported operation")
		return
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if e != nil {
		fail(w, 413, "invalid or oversized request")
		return
	}
	var q completionRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || !q.normalize() || !slices.Contains(p.aliases, q.Model) || len(q.Messages) == 0 || q.Stream || q.Max <= 0 || q.Max > 4096 {
		fail(w, 400, "expected a bounded non-streaming advisor request for the configured model")
		return
	}
	for _, m := range q.Messages {
		if (m.Role != "user" && m.Role != "assistant" && m.Role != "system") || m.Content == "" {
			fail(w, 400, "expected text messages")
			return
		}
	}
	route := ""
	if q.Settlement != nil {
		if !q.Settlement.valid() {
			fail(w, 400, "invalid payment or voucher")
			return
		}
		route = q.Settlement.Route
	}
	p.refresh(q.Model)
	n, selected, eligible := p.reserve(time.Now(), q.Model, q.Max, route)
	if !eligible {
		fail(w, 400, "route unavailable or model output limit exceeded")
		return
	}
	if n == nil {
		w.Header().Set("Retry-After", "1")
		fail(w, 503, "no worker slot available")
		return
	}
	failed := false
	defer func() { p.release(n, failed) }()
	if q.PlannerModel != "" {
		catalog := n.catalogPlanner && selected.ModelID == q.PlannerModel && n.targets[q.Model] == q.PlannerModel
		praecise := n.advisor != nil && n.advisor.cfg.Signed && !n.advisor.cfg.Remote
		if (!catalog && !praecise) || !selected.matchesPlanner(q.PlannerModel) || p.nodeHealth == "" || q.Settlement != nil || q.Remote || *q.Template.Thinking {
			fail(w, 403, "planner binding unavailable")
			return
		}
		q.PlannerModel = ""
	}
	if n.advisor != nil {
		failed = p.advise(w, r, n, q)
		return
	}
	if q.Remote {
		fail(w, 400, "remote opt-in requires a Praecise alias")
		return
	}
	// Re-encode validated fields. Never forward caller headers, credentials or URLs.
	alias := q.Model
	q.Model = selected.ID
	var body []byte
	endpoint := n.endpoint
	if q.Settlement != nil {
		var ok bool
		body, ok = q.paidBody()
		if !ok {
			fail(w, 400, "use a single leading system message and at least one chat message")
			return
		}
		endpoint = n.origin + "/"
	} else {
		body, _ = json.Marshal(q)
	}
	req, e := http.NewRequestWithContext(r.Context(), "POST", endpoint, bytes.NewReader(body))
	if e != nil {
		fail(w, 500, "invalid backend")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if q.Settlement != nil && n.auth == "tenzro-session" {
		e = n.proof(req)
	} else {
		e = n.authorize(req)
	}
	if e != nil {
		fail(w, 502, "local model identity unavailable")
		return
	}
	if !currentKey(p.tokenFile, p.token) {
		fail(w, 401, "unauthorized")
		return
	}
	if !admits(r.Context(), p.client, p.nodeHealth) {
		fail(w, 503, "node unavailable")
		return
	}
	hc := *p.client
	hc.Timeout = 80 * time.Second
	resp, e := hc.Do(req)
	if e != nil {
		failed = r.Context().Err() == nil
		fail(w, 502, "backend unavailable")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		failed = true
		fail(w, 502, "model server requires an authorized upstream identity")
		return
	}
	if resp.StatusCode != 200 {
		failed = resp.StatusCode >= 500 || resp.StatusCode == 429
		fail(w, 502, "backend refused request")
		return
	}
	reply, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if q.Settlement != nil && e == nil && len(reply) <= limit {
		q.Settlement.respond(w, reply, alias)
		return
	}
	var v struct {
		Choices []struct{ Message struct{ Content string } }
	}
	if e != nil || len(reply) > limit || json.Unmarshal(reply, &v) != nil || len(v.Choices) == 0 || v.Choices[0].Message.Content == "" {
		failed = true
		fail(w, 502, "invalid backend completion")
		return
	}
	// Only return the advisor text, never private provider metadata or tool calls.
	completion(w, alias, v.Choices[0].Message.Content, nil)
}
func main() {
	path := flag.String("config", "", "operator JSON file")
	info := flag.Bool("info", false, "show build target and role")
	check := flag.Bool("check", false, "validate configuration and resolve Tenzro catalog IDs without serving")
	control := flag.String("controller", "", "task controller configuration")
	execute := flag.String("worker", "", "task worker configuration")
	client := flag.String("session", "", "team operator configuration")
	flag.Parse()
	if *client != "" {
		if *path != "" || *control != "" || *execute != "" || *check || *info {
			log.Fatal("choose one role")
		}
		var cfg sessionClient
		readRole(*client, &cfg)
		if err := cfg.run(flag.Args(), os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *control != "" || *execute != "" {
		if *path != "" || (*control != "" && *execute != "") {
			log.Fatal("choose one role")
		}
		if *control != "" {
			var cfg controlConfig
			readRole(*control, &cfg)
			controller, err := newController(cfg)
			if err != nil {
				log.Fatal(err)
			}
			defer controller.store.close()
			if cfg.WorkerListener != nil {
				srv, ln, err := controller.workerServer()
				if err != nil {
					log.Fatal(err)
				}
				defer srv.Close()
				go func() {
					if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
						log.Fatal(err)
					}
				}()
			}
			serve(cfg.Listen, controller)
		} else {
			var cfg executorConfig
			readRole(*execute, &cfg)
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
			defer cancel()
			if e := cfg.run(ctx); e != nil {
				log.Fatal(e)
			}
		}
		return
	}
	if *info {
		fmt.Println("furcate-hosted", runtime.GOOS, runtime.GOARCH, "advisor")
		return
	}
	f, e := os.Open(*path)
	if e != nil {
		log.Fatal(e)
	}
	defer f.Close()
	var cfg Config
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF {
		log.Fatal("invalid configuration")
	}
	if *check {
		if cfg.Partial && cfg.Refresh == 0 {
			log.Fatal("partial startup requires catalog refresh")
		}
		cfg.Partial = false
	}
	p, e := newPool(cfg)
	if e != nil {
		log.Fatal(e)
	}
	if *check {
		for i, node := range p.nodes {
			for _, alias := range p.aliases {
				if b, ok := node.bindings[alias]; ok {
					fmt.Printf("backend=%d provider=%s alias=%q max_output_tokens=%d slots=%d upstream_credential=%t\n", i, node.provider, alias, b.Limit, node.slots, node.token != "" || node.cli != "")
				}
			}
		}
		return
	}
	defer p.closeAdvisors()
	serve(cfg.Listen, p)
}
func readRole(path string, v any) {
	raw, e := os.ReadFile(path)
	if e != nil || !decode(raw, v) {
		log.Fatal("invalid role configuration")
	}
}
func serve(addr string, h http.Handler) {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 95 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		srv.Shutdown(c)
		close(done)
	}()
	if e := srv.ListenAndServe(); !errors.Is(e, http.ErrServerClosed) {
		log.Fatal(e)
	}
	<-done
}

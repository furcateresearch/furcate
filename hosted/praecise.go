package main

// One operator-configured Praecise Cluster controller per backend. The site
// owns admission. Only a fixed model, scope and bounded user text cross the pipe.
import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type praeciseConfig struct {
	Binary  string   `json:"binary"`
	Plan    string   `json:"plan"`
	Alias   string   `json:"alias"`
	Model   string   `json:"model"`
	Nodes   []string `json:"allowed_nodes"`
	Max     int      `json:"max_output_tokens"`
	Timeout int      `json:"deadline_ms"`
	Signed  bool     `json:"require_signed"`
	Remote  bool     `json:"allow_remote"`
}

type advisorReply struct {
	Version  int     `json:"version"`
	OK       bool    `json:"ok"`
	Quote    bool    `json:"quote_only"`
	Estimate float64 `json:"estimate_ms"`
	Device   string  `json:"device"`
	Signed   bool    `json:"signed"`
	Elapsed  int64   `json:"elapsed_us"`
	Text     string  `json:"text"`
}
type advisorProcess struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	output *bufio.Reader
}

type advisor struct {
	cfg praeciseConfig
	// One slot per controller. Snapshot readers never wait for inference.
	mu    sync.Mutex
	child *advisorProcess
	stats sync.RWMutex
	last  advisorReply
}

// Byte identity also catches hard links, symbolic links and copied plans.
// Leave model semantics and worker selection to Praecise.
func planDigest(path string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return digest, errors.New("expected a regular Praecise plan")
	}
	f, err := os.Open(path)
	if err != nil {
		return digest, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return digest, err
	}
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

func newAdvisor(b Backend) (*advisor, error) {
	c := *b.Praecise
	if b.Slots != 1 ||
		b.URL != "" || b.TokenFile != "" || b.Auth != "" || b.CLI != "" || b.JobRoute != "" || b.JobCancel || b.JobTimeout != 0 || b.SettlementRoute != "" || b.Inventory ||
		b.TenzroModel != "" || len(b.TenzroModels)+len(b.IpnopsModels)+len(b.Kinds) > 0 || b.PoolID != "" ||
		!identifier.MatchString(c.Alias) || strings.TrimSpace(c.Model) == "" ||
		!filepath.IsAbs(c.Plan) || filepath.Clean(c.Plan) != c.Plan || !filepath.IsAbs(c.Binary) ||
		len(c.Nodes) == 0 || len(c.Nodes) > 128 || c.Max < 1 || c.Max > 4096 || c.Timeout < 1 || c.Timeout > 75000 || (c.Remote && !c.Signed) {
		return nil, errors.New("invalid Praecise scope, limits or mixed backend")
	}
	seen := map[string]bool{}
	for _, id := range c.Nodes {
		if !identifier.MatchString(id) || seen[id] {
			return nil, errors.New("invalid Praecise node scope")
		}
		seen[id] = true
	}
	return &advisor{cfg: c}, nil
}

func (a *advisor) start() error {
	cmd := exec.Command(a.cfg.Binary, a.cfg.Plan, "--advisor")
	// Keep gateway credentials out of the controller's environment.
	cmd.Env = []string{}
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "TMP", "TEMP", "SystemRoot", "USERPROFILE", "LOCALAPPDATA", "LD_LIBRARY_PATH", "CUDA_VISIBLE_DEVICES", "PRAECISE_REMOTE_ALLOW"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	if a.cfg.Remote {
		if v, ok := os.LookupEnv("SSH_AUTH_SOCK"); ok {
			cmd.Env = append(cmd.Env, "SSH_AUTH_SOCK="+v)
		}
	}
	in, e := cmd.StdinPipe()
	if e != nil {
		return e
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		in.Close()
		return e
	}
	if e = cmd.Start(); e != nil {
		in.Close()
		out.Close()
		return e
	}
	a.child = &advisorProcess{cmd, in, bufio.NewReaderSize(out, limit+1)}
	return nil
}

func (a *advisor) stop() {
	if a.child == nil {
		return
	}
	child := a.child
	a.child = nil
	child.input.Close()
	_ = child.cmd.Process.Kill()
	_ = child.cmd.Wait()
}
func (p *pool) closeAdvisors() {
	for _, n := range p.nodes {
		if a := n.advisor; a != nil {
			a.mu.Lock()
			a.stop()
			a.mu.Unlock()
		}
	}
}

func (a *advisor) exchange(ctx context.Context, prompt string, max int, remote, quote bool) (advisorReply, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var empty advisorReply
	if ctx.Err() != nil || (remote && !a.cfg.Remote) || max < 1 || max > a.cfg.Max {
		return empty, errors.New("advisor request outside scope")
	}
	if a.child == nil {
		if err := a.start(); err != nil {
			return empty, err
		}
	}
	child := a.child
	c := a.cfg
	call := map[string]any{"version": 1, "model": c.Model, "allowed_nodes": c.Nodes, "prompt": prompt, "max_tokens": max,
		"deadline_ms": c.Timeout, "remote": remote, "require_signed": c.Signed, "quote_only": quote}
	done := make(chan advisorReply, 1)
	go func() {
		var result advisorReply
		if json.NewEncoder(child.input).Encode(call) == nil {
			if line, err := child.output.ReadSlice('\n'); err == nil && len(line) <= limit && json.Unmarshal(line, &result) == nil {
				done <- result
				return
			}
		}
		done <- empty
	}()
	select {
	case <-ctx.Done():
		a.stop()
		<-done
		return empty, ctx.Err()
	case reply := <-done:
		valid := reply.Version == 1 && reply.OK && reply.Quote == quote && reply.Estimate > 0 && reply.Estimate <= float64(c.Timeout)
		if quote {
			valid = valid && reply.Text == ""
		} else {
			valid = valid && reply.Text != "" && len(reply.Text) <= 256<<10 && reply.Elapsed > 0 &&
				(reply.Device == "metal" || reply.Device == "cuda" || reply.Device == "cpu") && (!c.Signed || reply.Signed)
		}
		if !valid {
			if reply.Version != 1 || reply.OK {
				a.stop()
			}
			return empty, errors.New("advisor refused request")
		}
		if !quote {
			a.stats.Lock()
			a.last = advisorReply{Device: reply.Device, Signed: reply.Signed, Elapsed: reply.Elapsed, Estimate: reply.Estimate}
			a.stats.Unlock()
		}
		return reply, nil
	}
}

func (a *advisor) report() map[string]any {
	a.stats.RLock()
	defer a.stats.RUnlock()
	m := map[string]any{"max_output_tokens": a.cfg.Max, "require_signed": a.cfg.Signed, "allow_remote": a.cfg.Remote}
	if a.last.Device != "" {
		m["last_device"] = a.last.Device
		m["last_signed"] = a.last.Signed
		m["last_ms"] = math.Ceil(float64(a.last.Elapsed) / 1000)
		m["estimate_ms"] = math.Ceil(a.last.Estimate)
	}
	return map[string]any{"models": map[string]any{a.cfg.Alias: m}}
}

func (p *pool) advise(w http.ResponseWriter, r *http.Request, n *worker, q completionRequest) bool {
	a := n.advisor
	if len(q.Messages) != 1 || q.Messages[0].Role != "user" || q.Effort != "" ||
		(q.Template.Thinking != nil && *q.Template.Thinking) || (q.Temperature != nil && *q.Temperature != 0) ||
		(q.Remote && !a.cfg.Remote) || q.Settlement != nil {
		fail(w, 400, "expected one fast, greedy user message in the configured scope")
		return false
	}
	if !currentKey(p.tokenFile, p.token) {
		fail(w, 401, "unauthorized")
		return false
	}
	if !admits(r.Context(), p.client, p.nodeHealth) {
		fail(w, 503, "node unavailable")
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(a.cfg.Timeout)*time.Millisecond)
	defer cancel()
	result, err := a.exchange(ctx, q.Messages[0].Content, q.Max, q.Remote, false)
	if err != nil {
		fail(w, 503, "inference unavailable")
		return r.Context().Err() == nil
	}
	completion(w, q.Model, result.Text, nil)
	return false
}

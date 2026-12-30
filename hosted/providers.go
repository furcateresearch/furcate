package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"
)

// A binding is private. The public catalog contains only operator aliases.
type binding struct {
	ID         string
	ModelID    string
	EndpointID string
	Limit      int
	Context    int
}
type record struct {
	ID         string   `json:"id"`
	ModelID    string   `json:"model_id"`
	EndpointID string   `json:"endpoint_id"`
	Status     string   `json:"status"`
	Kind       string   `json:"kind"`
	Input      []string `json:"input_modalities"`
	Output     []string `json:"output_modalities"`
	Max        int      `json:"max_output_tokens"`
	Context    int      `json:"context_length"`
}

func (n *worker) authorize(r *http.Request) error {
	if n.auth == "tenzro-session" {
		if r.URL.Path != chat {
			return nil
		}
		return n.proof(r)
	}
	if n.token == "" {
		return nil
	}
	if n.auth == "tenzro-key" {
		r.Header.Set("X-Tenzro-Api-Key", n.token)
	} else {
		r.Header.Set("Authorization", "Bearer "+n.token)
	}
	return nil
}

func (n *worker) api(ctx context.Context, client *http.Client, path string, body any, out any) error {
	var reader io.Reader
	method := "GET"
	if body != nil {
		data, e := json.Marshal(body)
		if e != nil {
			return e
		}
		reader = bytes.NewReader(data)
		method = "POST"
	}
	r, err := http.NewRequestWithContext(ctx, method, n.origin+path, reader)
	if err != nil {
		return err
	}
	if err := n.authorize(r); err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := client.Do(r)
	if err != nil {
		return errors.New("provider unreachable")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("provider HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, out) != nil {
		return errors.New("invalid provider reply")
	}
	return nil
}

func (n *worker) discover(parent context.Context, client *http.Client) (map[string]binding, error) {
	bindings := map[string]binding{}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	var catalog struct {
		Data []record `json:"data"`
	}
	path := "/v1/models"
	if n.provider == "ipnops" {
		path = "/endpoint/models"
	}
	if err := n.api(ctx, client, path, nil, &catalog); err != nil {
		return nil, err
	}
	for alias, target := range n.targets {
		if alias == "" || target == "" {
			return nil, errors.New("empty model binding")
		}
		for _, m := range catalog.Data {
			if m.ID == "" {
				continue
			}
			if n.provider == "tenzro" {
				if m.Status != "online" || (m.ModelID != target && m.ID != target) || !slices.Contains(m.Input, "text") || !slices.Contains(m.Output, "text") {
					continue
				}
			} else if m.Kind != "chat" || m.ID != target {
				continue
			}
			if _, exists := bindings[alias]; exists {
				return nil, errors.New("ambiguous model, configure the exact id")
			}
			bindings[alias] = binding{m.ID, m.ModelID, m.EndpointID, m.Max, m.Context}
		}
		if _, ok := bindings[alias]; !ok {
			return nil, fmt.Errorf("no online text model matches %q", target)
		}
	}
	return bindings, nil
}

type load struct {
	Model    string `json:"model_id"`
	State    string `json:"state"`
	InFlight int    `json:"in_flight"`
	Max      int    `json:"max_concurrent"`
	Queue    int    `json:"queue_depth"`
}

func (n *worker) tenzroCapacity(ctx context.Context, client *http.Client) (map[string]any, error) {
	var rpc struct {
		Result struct {
			Providers []struct {
				Source   string `json:"source"`
				Status   string `json:"status"`
				Endpoint string `json:"endpoint_id"`
				Tier     string `json:"hardware_tier"`
				At       int64  `json:"load_as_of_ms"`
				Loads    []load `json:"model_load"`
			} `json:"providers"`
		} `json:"result"`
	}
	request := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tenzro_listProviders", "params": map[string]int{"limit": 10}}
	if e := n.api(ctx, client, "/", request, &rpc); e != nil {
		return nil, e
	}
	for _, pr := range rpc.Result.Providers {
		if pr.Source != "local" || pr.Status != "active" || pr.Endpoint == "" {
			continue
		}
		reports := map[string]any{}
		for alias, b := range n.bindings {
			if b.EndpointID != pr.Endpoint || b.ModelID == "" {
				continue
			}
			for _, l := range pr.Loads {
				if l.Model == b.ModelID {
					reports[alias] = map[string]any{"state": l.State, "in_flight": l.InFlight, "max_concurrent": l.Max, "queue_depth": l.Queue, "context_length": b.Context, "max_output_tokens": b.Limit}
				}
			}
		}
		if len(reports) > 0 {
			return map[string]any{"hardware_tier": pr.Tier, "load_as_of_ms": pr.At, "models": reports}, nil
		}
	}
	return nil, errors.New("no matching local provider load")
}

var identifier = regexp.MustCompile("^[A-Za-z0-9_-]{1,100}$")

type gpu struct {
	Vendor string   `json:"vendor"`
	Name   string   `json:"name"`
	VRAM   *float64 `json:"vram_gb"`
}
type ipWorker struct {
	Live    bool     `json:"live"`
	Revoked any      `json:"revoked_at"`
	Kinds   []string `json:"kinds"`
	Slots   int      `json:"slots"`
	Running int      `json:"running"`
	Caps    struct {
		OS     string   `json:"os"`
		Arch   string   `json:"arch"`
		Cores  int      `json:"cores"`
		Memory *float64 `json:"memory_gb"`
		GPUs   []gpu    `json:"gpus"`
		Node   struct {
			Draining bool                `json:"draining"`
			Ready    map[string][]string `json:"ready"`
		} `json:"node"`
	} `json:"caps"`
}

func (n *worker) ipnopsCapacity(ctx context.Context, c *http.Client) (map[string]any, error) {
	var catalog struct {
		Pool  string                     `json:"pool"`
		Kinds map[string]json.RawMessage `json:"kinds"`
		Live  int                        `json:"live_machines"`
	}
	if e := n.api(ctx, c, "/kinds?detail=0&pool="+url.QueryEscape(n.poolID), nil, &catalog); e != nil {
		return nil, e
	}
	if catalog.Pool != n.poolID || catalog.Kinds == nil {
		return nil, errors.New("wrong or missing pool")
	}
	kinds := []string{}
	for k := range catalog.Kinds {
		if slices.Contains(n.kinds, k) {
			kinds = append(kinds, k)
		}
	}
	slices.Sort(kinds)
	out := map[string]any{"kinds": kinds, "live_machines": catalog.Live}
	if !n.inventory {
		return out, nil
	}
	var list struct {
		Workers []ipWorker `json:"workers"`
	}
	if e := n.api(ctx, c, "/pools/"+n.poolID+"/workers", nil, &list); e != nil {
		return nil, e
	}
	workers := []map[string]any{}
	for _, w := range list.Workers {
		if !w.Live || w.Revoked != nil || w.Caps.Node.Draining || w.Slots < 1 || w.Running < 0 {
			continue
		}
		active := []string{}
		ready := map[string][]string{}
		for _, k := range kinds {
			if slices.Contains(w.Kinds, k) {
				active = append(active, k)
				ready[k] = w.Caps.Node.Ready[k]
			}
		}
		if len(active) == 0 {
			continue
		}
		workers = append(workers, map[string]any{"os": w.Caps.OS, "arch": w.Caps.Arch, "cores": w.Caps.Cores, "memory_gb": w.Caps.Memory, "gpus": w.Caps.GPUs, "slots": w.Slots, "running": w.Running, "free": max(0, w.Slots-w.Running), "kinds": active, "ready": ready})
	}
	out["workers"] = workers
	return out, nil
}

// Snapshot on demand only. Never follow links included in provider data.
func (p *pool) capacity(ctx context.Context) []map[string]any {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	out := []map[string]any{}
	for i, n := range p.snapshot() {
		var details map[string]any
		var e error
		switch {
		case n.advisor != nil:
			details = n.advisor.report()
		case n.provider == "tenzro":
			details, e = n.tenzroCapacity(ctx, p.client)
		case n.poolID != "":
			details, e = n.ipnopsCapacity(ctx, p.client)
		default:
			continue
		}
		row := map[string]any{"backend": i, "provider": n.provider, "available": e == nil}
		if e == nil {
			row["reported"] = details
		}
		out = append(out, row)
	}
	return out
}

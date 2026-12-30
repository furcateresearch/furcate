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
	"strings"
	"time"
)

type service struct {
	Health string `json:"health"`
	Unit   string `json:"unit"`
}
type executorConfig struct {
	Teams        map[string]localTeam `json:"teams,omitempty"`
	NodeHealth   string               `json:"node_health,omitempty"`
	Mesh         *meshKeys            `json:"cluster_tls,omitempty"`
	Gateway      string               `json:"gateway"`
	GatewayToken string               `json:"gateway_token_file"`
	Models       []string             `json:"models"`
	Site         string               `json:"site"`
	Name         string               `json:"name"`
	TokenFile    string               `json:"token_file"`
	Controllers  []string             `json:"controllers"`
	Sum          bool                 `json:"sum"`
	Services     map[string]service   `json:"services"`
}

var serviceName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,126}$")

func (w executorConfig) validate() error {
	if !identifier.MatchString(w.Site) || !identifier.MatchString(w.Name) || len(w.Controllers) == 0 {
		return errors.New("need site, name and controllers")
	}
	if !nodeHealthURL(w.NodeHealth) {
		return errors.New("node health must be numeric loopback /healthz")
	}
	if err := w.validateTeams(); err != nil {
		return err
	}
	for _, addr := range w.Controllers {
		if !validOrigin(addr) || (w.Mesh != nil && !strings.HasPrefix(addr, "https://")) {
			return errors.New("invalid controller origin")
		}
	}
	if len(w.Models) > 0 {
		u, e := url.Parse(w.Gateway)
		if e != nil || !validOrigin(w.Gateway) || !loopback(u.Host) || w.GatewayToken == "" {
			return errors.New("inference requires a local gateway and token file")
		}
	}
	for id, s := range w.Services {
		u, e := url.Parse(s.Health)
		if !identifier.MatchString(id) || e != nil || u.User != nil || !loopback(u.Host) || (u.Scheme != "http" && u.Scheme != "https") || u.RawQuery != "" || u.Fragment != "" || (s.Unit != "" && !serviceName.MatchString(s.Unit)) {
			return errors.New("invalid local service")
		}
	}
	return nil
}

func post(ctx context.Context, h *http.Client, addr, key string, value any, reply any) (int, error) {
	data, e := json.Marshal(value)
	if e != nil {
		return 0, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", addr, bytes.NewReader(data))
	if e != nil {
		return 0, e
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	res, e := h.Do(req)
	if e != nil {
		return 0, e
	}
	defer res.Body.Close()
	if res.StatusCode == 204 {
		return 204, nil
	}
	if res.StatusCode != 200 {
		return res.StatusCode, errors.New("controller declined request")
	}
	return 200, json.NewDecoder(io.LimitReader(res.Body, 128<<10)).Decode(reply)
}

func healthy(ctx context.Context, h *http.Client, addr string) bool {
	timeout, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, e := http.NewRequestWithContext(timeout, "GET", addr, nil)
	if e != nil {
		return false
	}
	res, e := h.Do(req)
	if e != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == 200
}

type serviceAction func(context.Context, string, string) error

// Only a service proven stopped can be started. Never restart or reconfigure
// an already running service. Unknown state leaves the system untouched.
func recoverService(ctx context.Context, s service, check func() bool, action serviceAction) string {
	if check() {
		return "ok"
	}
	if s.Unit == "" || action(ctx, s.Unit, "inactive") != nil {
		return "failed"
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 14*time.Second {
		return "failed"
	}
	if action(ctx, s.Unit, "start") != nil {
		return "uncertain"
	}
	for _, delay := range []time.Duration{0, time.Second, 2 * time.Second} {
		select {
		case <-time.After(delay):
			if check() {
				return "ok"
			}
		case <-ctx.Done():
			return "uncertain"
		}
	}
	if action(ctx, s.Unit, "stop") == nil && action(ctx, s.Unit, "inactive") == nil {
		return "rolled_back"
	}
	return "uncertain"
}
func (w executorConfig) execute(ctx context.Context, h *http.Client, a assignment, key string) receipt {
	r := receipt{ID: a.ID, Index: a.Index, Attempt: a.Attempt, Outcome: "failed"}
	if !w.acceptTurn(a) {
		r.MAC = sign(a, r, key)
		return r
	}
	switch a.Kind {
	case "turn":
		r.Outcome = "ok"
	case "infer":
		if a.generation.valid() && a.MaxTokens >= 0 && a.MaxTokens <= 4096 && slices.Contains(w.Models, a.Target) && len(a.Prompt) > 0 && len(a.Prompt) <= 4096 {
			gatewayKey, e := token(w.GatewayToken)
			if e == nil && key != gatewayKey {
				budget := a.generation.budget(a.MaxTokens)
				q := map[string]any{"model": a.Target, "max_tokens": budget, "temperature": 0, "messages": []any{map[string]string{"role": "user", "content": a.Prompt}}, "mode": a.Mode, "reasoning_effort": a.Effort}
				if a.Coordination != nil {
					q["planner_model"] = a.Coordination.Model
				}
				var reply struct {
					Choices []struct{ Message struct{ Content string } }
				}
				r.Outcome = "uncertain"
				inference := *h
				inference.Timeout = 93 * time.Second
				if _, e = post(ctx, &inference, w.Gateway+chat, gatewayKey, q, &reply); e == nil && len(reply.Choices) == 1 {
					text := reply.Choices[0].Message.Content
					if len(text) > 0 && len(text) <= 4096 {
						r.Text = text
						r.Outcome = "ok"
					}
				}
			}
		}
	case "sum":
		if w.Sum && len(a.Values) <= 4096 {
			r.Outcome = "ok"
			for _, v := range a.Values {
				if v > 1e12 || v < -1e12 {
					r.Outcome = "failed"
					break
				}
				r.Sum += v
			}
		}
	case "probe", "restore":
		if s, ok := w.Services[a.Target]; ok {
			check := func() bool { return healthy(ctx, h, s.Health) }
			if a.Kind == "restore" {
				r.Outcome = recoverService(ctx, s, check, manage)
			} else if check() {
				r.Outcome = "ok"
			}
		}
	}
	r.MAC = sign(a, r, key)
	return r
}
func (w executorConfig) run(ctx context.Context) error {
	if e := w.validate(); e != nil {
		return e
	}
	key, e := token(w.TokenFile)
	if e != nil {
		return e
	}
	h := &http.Client{Timeout: 16 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer h.CloseIdleConnections()
	local := h
	if w.Mesh != nil {
		cfg, err := w.Mesh.config(false)
		if err != nil {
			return err
		}
		h = &http.Client{Timeout: local.Timeout, Transport: &http.Transport{TLSClientConfig: cfg}, CheckRedirect: local.CheckRedirect}
		defer h.CloseIdleConnections()
	}
	index := 0
	for ctx.Err() == nil {
		if !admits(ctx, local, w.NodeHealth) {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(30 * time.Second):
				continue
			}
		}
		base := w.Controllers[index]
		var a assignment
		status, e := post(ctx, h, base+"/v1/claim?wait=1", key, nil, &a)
		if status == 401 || status == 403 {
			return errors.New("worker credential refused")
		}
		if e != nil {
			index = (index + 1) % len(w.Controllers)
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		if status == 204 {
			continue
		}
		if a.Site != w.Site || a.Owner != w.Name || a.Attempt < 1 || !identifier.MatchString(a.ID) {
			return fmt.Errorf("invalid assignment for %s", w.Name)
		}
		if a.Until <= time.Now().Unix() || !admits(ctx, local, w.NodeHealth) {
			continue
		}
		deadline := time.Unix(a.Until, 0)
		run, cancel := context.WithDeadline(ctx, deadline.Add(-3*time.Second))
		if a.Kind == "restore" || a.Kind == "infer" {
			var response struct{ Confirmed bool }
			_, err := post(run, h, base+"/v1/confirm", key, a, &response)
			if err != nil || !response.Confirmed {
				cancel()
				continue
			}
		}
		r := w.execute(run, local, a, key)
		cancel()
		for i := 0; i < len(w.Controllers)+1 && ctx.Err() == nil; i++ {
			ack, stop := context.WithDeadline(ctx, deadline)
			var reply any
			status, e = post(ack, h, w.Controllers[index]+"/v1/receipt", key, r, &reply)
			stop()
			if e == nil || status == 409 {
				break
			}
			index = (index + 1) % len(w.Controllers)
		}
	}
	return nil
}

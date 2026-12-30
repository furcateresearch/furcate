package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Optional for standalone workers. A configured node has the final say on
// new work. No operator credentials are sent to the health endpoint.
func nodeHealthURL(raw string) bool {
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	return err == nil && loopback(u.Host) && (u.Scheme == "http" || u.Scheme == "https") && raw == u.Scheme+"://"+u.Host+"/healthz"
}

func admits(ctx context.Context, h *http.Client, raw string) bool {
	if raw == "" {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return false
	}
	res, err := h.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false
	}
	const bound = 64 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, bound+1))
	var state struct {
		Accept bool   `json:"accepts_work"`
		State  string `json:"state"`
	}
	return err == nil && len(data) <= bound && json.Unmarshal(data, &state) == nil && state.Accept && state.State == "active"
}

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
)

// Job forwarding is separately enabled by the operator. One instance serves a
// single trust domain. A request cannot name a provider URL or change pools.
type jobRequest struct {
	Kind       string            `json:"kind"`
	Key        string            `json:"idempotency_key"`
	Params     map[string]any    `json:"params"`
	Inputs     map[string]string `json:"inputs"`
	MaxSeconds int               `json:"max_seconds"`
}
type jobView struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Pool  string `json:"pool"`
	State string `json:"state"`
}

func (p *pool) job(w http.ResponseWriter, r *http.Request) {
	name, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/jobs/"), "/")
	var n *worker
	for _, candidate := range p.nodes {
		if candidate.jobRoute != "" && candidate.jobRoute == name {
			n = candidate
			break
		}
	}
	if n == nil {
		fail(w, 404, "unknown job route")
		return
	}
	var out jobView
	var body any
	path := "/jobs"
	kind := ""
	switch {
	case r.Method == "POST" && id == "":
		var job jobRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
		dec.DisallowUnknownFields()
		dec.UseNumber()
		if dec.Decode(&job) != nil || dec.Decode(new(any)) != io.EOF || !slices.Contains(n.kinds, job.Kind) || !identifier.MatchString(job.Key) || job.MaxSeconds < 1 || job.MaxSeconds > n.jobTimeout {
			fail(w, 400, "invalid job, time budget or idempotency key")
			return
		}
		kind = job.Kind
		body = struct {
			jobRequest
			Pool string `json:"pool"`
		}{job, n.poolID}
	case r.Method == "POST" && n.jobCancel && strings.HasSuffix(id, "/cancel"):
		id = strings.TrimSuffix(id, "/cancel")
		if !identifier.MatchString(id) {
			fail(w, 400, "invalid job id")
			return
		}
		path += "/" + id
		// Read the immutable pool and kind before authorizing a side effect.
		var existing jobView
		if n.api(r.Context(), p.client, path, nil, &existing) != nil || existing.ID != id || existing.Pool != n.poolID || !slices.Contains(n.kinds, existing.Kind) {
			fail(w, 403, "cannot confirm job scope")
			return
		}
		kind = existing.Kind
		path += "/cancel"
		body = struct{}{}
	case r.Method == "GET" && identifier.MatchString(id):
		path += "/" + id
	default:
		fail(w, 400, "invalid job request")
		return
	}
	if e := n.api(r.Context(), p.client, path, body, &out); e != nil {
		fail(w, 502, "job status uncertain, check the provider before retrying with the same key")
		return
	}
	if out.Pool != n.poolID || !identifier.MatchString(out.ID) || !slices.Contains(n.kinds, out.Kind) || (id != "" && out.ID != id) || (kind != "" && out.Kind != kind) || out.State == "" {
		fail(w, 502, "provider job did not match the authorized route")
		return
	}
	// No signed links, machine labels, inputs, prompts or raw provider errors.
	json.NewEncoder(w).Encode(map[string]string{"route": name, "id": out.ID, "kind": out.Kind, "state": out.State})
}

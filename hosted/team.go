package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// A team principal is dedicated to sessions. It cannot submit ordinary tasks.
// The model worker and each participant must independently opt in by author.
type requiredProbe struct {
	Worker  string `json:"worker"`
	Service string `json:"service"`
}
type teamPolicy struct {
	Required []requiredProbe `json:"required_probes,omitempty"`
	Planner  string          `json:"planner"`
	Alias    string          `json:"alias"`
	Model    string          `json:"model"`
	Members  []string        `json:"members"`
	Services []string        `json:"services,omitempty"`
	Turns    int             `json:"turns"`
}
type localTeam struct {
	Member bool     `json:"member,omitempty"`
	Peers  []string `json:"peers,omitempty"`
	Model  string   `json:"model,omitempty"`
	Alias  string   `json:"alias,omitempty"`
}
type coordination struct {
	Author  string    `json:"author"`
	Session string    `json:"session"`
	Model   string    `json:"model,omitempty"`
	Note    *decision `json:"note,omitempty"`
}
type decision struct {
	Action  string  `json:"action"`
	Peer    string  `json:"peer,omitempty"`
	Text    string  `json:"text,omitempty"`
	Service string  `json:"service,omitempty"`
	Values  []int64 `json:"values,omitempty"`
}

var internalTaskID = regexp.MustCompile(`^team_[0-9a-f]{64}_[0-9]+$`)
var miniID = regexp.MustCompile(`(?i)^([a-z0-9._-]+/)?minicpm([0-9_.:-][a-z0-9._:-]*)?$`)

func miniModel(id string) bool {
	return len(id) <= 128 && miniID.MatchString(id) && !strings.Contains(strings.ToLower(id), "glimmer")
}
func (b binding) matchesPlanner(pin string) bool {
	id := b.ModelID
	if id == "" {
		id = b.ID
	}
	return miniModel(pin) && id == pin
}
func distinctIDs(ids []string, max int) bool {
	seen := map[string]bool{}
	for _, id := range ids {
		if !identifier.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return len(ids) <= max
}
func validateTeams(cfg controlConfig) error {
	for _, p := range cfg.Principals {
		t := p.Team
		if t == nil {
			continue
		}
		err := errors.New("invalid or unbounded team policy")
		if p.Role != "agent" || !miniModel(t.Model) || !identifier.MatchString(t.Alias) || t.Turns < 1 || t.Turns > 12 || p.MaxActive < 1 || p.TokenBudget < 384 ||
			len(t.Members) < 1 || !distinctIDs(t.Members, 8) || !distinctIDs(t.Services, 8) || !permitted(p, "infer", t.Alias) || !permitted(p, "turn", "") {
			return err
		}
		if !slices.ContainsFunc(cfg.Principals, func(a principal) bool {
			return a.Role == "worker" && a.Name == t.Planner && permitted(a, "infer", t.Alias) && permitted(a, "plan", "")
		}) {
			return err
		}
		for _, name := range t.Members {
			if !slices.ContainsFunc(cfg.Principals, func(a principal) bool { return a.Role == "worker" && a.Name == name && permitted(a, "turn", "") }) {
				return err
			}
		}
		if len(t.Required) > 8 || len(t.Required) >= t.Turns {
			return err
		}
		for _, check := range t.Required {
			if !slices.Contains(t.Members, check.Worker) || !slices.Contains(t.Services, check.Service) ||
				!slices.ContainsFunc(cfg.Principals, func(a principal) bool { return a.Name == check.Worker && permitted(a, "probe", check.Service) }) {
				return err
			}
		}
		for _, svc := range t.Services {
			if !permitted(p, "probe", svc) {
				return err
			}
		}
	}
	return nil
}
func (w executorConfig) validateTeams() error {
	for author, t := range w.Teams {
		if !t.Member && (t.Model == "" || len(t.Peers) > 0) || w.NodeHealth == "" || !identifier.MatchString(author) || !distinctIDs(t.Peers, 8) ||
			(t.Model != "" || t.Alias != "") && (!miniModel(t.Model) || !identifier.MatchString(t.Alias) || !slices.Contains(w.Models, t.Alias)) {
			return errors.New("team requires native admission and explicit peers or model binding")
		}
	}
	return nil
}
func short(s string) bool {
	return utf8.ValidString(s) && len(s) <= 384 && strings.TrimSpace(s) != "" && !strings.ContainsAny(s, "\x00\x1b")
}
func (w executorConfig) acceptTurn(a assignment) bool {
	c := a.Coordination
	if c == nil {
		return a.Kind != "turn"
	}
	t, ok := w.Teams[c.Author]
	if !ok || w.NodeHealth == "" || a.Owner != w.Name || !identifier.MatchString(c.Session) {
		return false
	}
	if a.Kind == "infer" {
		return miniModel(c.Model) && c.Model == t.Model && t.Alias == a.Target && c.Note == nil && a.Mode == "fast" && a.Effort == "" && a.MaxTokens == 384
	}
	if !t.Member || c.Model != "" {
		return false
	}
	switch a.Kind {
	case "turn":
		n := c.Note
		if n == nil || !short(n.Text) || n.Service != "" || n.Values != nil {
			return false
		}
		switch n.Action {
		case "receive", "delegate":
			return n.Peer != w.Name && slices.Contains(t.Peers, n.Peer)
		case "start", "finish":
			return n.Peer == ""
		}
	case "probe", "sum":
		return c.Note == nil
	}
	return false
}

// A single, exact JSON object. Reject ambiguous duplicate keys, alternate
// casing, nulls and any fields outside the selected action's schema.
func parseDecision(text string) (decision, bool) {
	var d decision
	if !decode([]byte(text), &d) {
		return d, false
	}
	fields := map[string]bool{"action": true}
	switch d.Action {
	case "delegate":
		if !identifier.MatchString(d.Peer) {
			return d, false
		}
		fields["peer"] = true
		fallthrough
	case "finish":
		if !short(d.Text) {
			return d, false
		}
		fields["text"] = true
	case "probe":
		if !identifier.MatchString(d.Service) {
			return d, false
		}
		fields["service"] = true
	case "sum":
		if len(d.Values) < 1 || len(d.Values) > 32 {
			return d, false
		}
		for _, v := range d.Values {
			if v < -1e12 || v > 1e12 {
				return d, false
			}
		}
		fields["values"] = true
	default:
		return d, false
	}
	dec := json.NewDecoder(bytes.NewBufferString(text))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return d, false
	}
	for dec.More() {
		key, err := dec.Token()
		k, ok := key.(string)
		if err != nil || !ok || !fields[k] || dec.Decode(new(json.RawMessage)) != nil {
			return d, false
		}
		delete(fields, k)
	}
	return d, len(fields) == 0
}

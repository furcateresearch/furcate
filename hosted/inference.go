package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

type generation struct {
	Mode   string `json:"mode,omitempty"`
	Effort string `json:"reasoning_effort,omitempty"`
}

func (g generation) valid() bool {
	switch g.Mode {
	case "", "fast", "reasoning":
	default:
		return false
	}
	switch g.Effort {
	case "":
		return true
	case "low", "medium", "high", "xhigh":
		return g.Mode != "fast"
	}
	return false
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
type completionRequest struct {
	PlannerModel string `json:"planner_model,omitempty"`
	Remote       bool   `json:"praecise_remote,omitempty"`
	generation
	Model       string    `json:"model"`
	Messages    []message `json:"messages"`
	Stream      bool      `json:"stream"`
	Max         int       `json:"max_tokens"`
	Temperature *float64  `json:"temperature,omitempty"`
	Template    struct {
		Thinking *bool `json:"enable_thinking"`
	} `json:"chat_template_kwargs"`
	Settlement *settlement `json:"settlement,omitempty"`
}

func (q *completionRequest) normalize() bool {
	if !q.generation.valid() {
		return false
	}
	thinking := q.Mode == "reasoning" || q.Effort != ""
	if flag := q.Template.Thinking; flag != nil {
		if (q.Mode != "" || q.Effort != "") && *flag != thinking {
			return false
		}
		thinking = *flag
	}
	q.Template.Thinking = &thinking
	q.Mode = "" // Local routing option, never forwarded.
	return true
}

// Only the payer issues authorizations. Preserve the signed JSON exactly in
// value (including large integers) and delegate signature and replay checks
// to the selected Tenzro node. No wallet access or automatic retries here.
type settlement struct {
	Route   string          `json:"route"`
	Mode    string          `json:"mode"`
	Payment json.RawMessage `json:"payment,omitempty"`
	Voucher json.RawMessage `json:"channel_voucher,omitempty"`
}

func hasFields(raw json.RawMessage, fields ...string) bool {
	var obj map[string]json.RawMessage
	if len(raw) > 65536 || json.Unmarshal(raw, &obj) != nil {
		return false
	}
	for _, k := range fields {
		if v := string(obj[k]); v == "" || v == "null" || v == `""` {
			return false
		}
	}
	return true
}
func (s settlement) valid() bool {
	if !identifier.MatchString(s.Route) {
		return false
	}
	switch s.Mode {
	case "per_request":
		return len(s.Voucher) == 0 && hasFields(s.Payment, "payment_id", "payer", "authorization")
	case "session":
		return len(s.Payment) == 0 && hasFields(s.Voucher, "escrow_id", "cumulative_amount", "public_key", "signature")
	}
	return false
}
func (q completionRequest) paidBody() ([]byte, bool) {
	p := map[string]any{"model": q.Model, "max_tokens": q.Max, "enable_thinking": *q.Template.Thinking}
	if q.Effort != "" {
		p["reasoning_effort"] = q.Effort
	}
	if q.Temperature != nil {
		p["temperature"] = *q.Temperature
	}
	if q.Settlement.Mode == "session" {
		p["channel_voucher"] = q.Settlement.Voucher
	} else {
		p["payment"] = q.Settlement.Payment
	}
	msgs := []any{}
	for i, m := range q.Messages {
		if m.Role == "system" {
			if i != 0 {
				return nil, false
			}
			p["system"] = m.Content
		} else {
			msgs = append(msgs, map[string]any{"role": m.Role, "content": []any{map[string]string{"type": "text", "text": m.Content}}})
		}
	}
	if len(msgs) == 0 {
		return nil, false
	}
	p["messages"] = msgs
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tenzro_chat", "params": p})
	return b, err == nil
}

type charge struct {
	Status   string `json:"status"`
	Via      string `json:"via"`
	Tx       string `json:"tx_hash,omitempty"`
	Ref      string `json:"reference,omitempty"`
	PayRef   string `json:"pay_ref,omitempty"`
	Amount   string `json:"amount,omitempty"`
	Wei      string `json:"amount_wei,omitempty"`
	Provider string `json:"provider,omitempty"`
	Fee      string `json:"network_fee,omitempty"`
	Credit   string `json:"payee_credit,omitempty"`
	Leg      string `json:"declared_leg,omitempty"`
}

func (s settlement) respond(w http.ResponseWriter, raw []byte, alias string) {
	var rpc struct {
		JSONRPC string
		ID      int
		Error   *struct{ Code int }
		Result  struct {
			Content    []struct{ Type, Text string }
			Settlement charge
		}
	}
	if json.Unmarshal(raw, &rpc) != nil || rpc.JSONRPC != "2.0" || rpc.ID != 1 {
		fail(w, 502, "unknown settlement outcome, reconcile before retry")
		return
	}
	if rpc.Error != nil {
		if rpc.Error.Code == -32026 {
			fail(w, 402, "payment channel required")
			return
		}
		if rpc.Error.Code == -32023 {
			fail(w, 402, "settlement rejected")
			return
		}
		fail(w, 502, "Tenzro RPC refused request, check payment status")
		return
	}
	c := rpc.Result.Settlement
	valid := s.Mode == "per_request" && c.Via == "ledger" && (c.Status == "settled" || c.Status == "pending") && c.Tx != "" && c.Amount != ""
	valid = valid || s.Mode == "session" && c.Via == "channel" && c.Status == "settled" && c.Ref != "" && c.Wei != ""
	if !valid && !(c.Status == "not_applicable" && c.Via == "") {
		fail(w, 502, "unconfirmed settlement, reconcile before retry")
		return
	}
	var text strings.Builder
	for _, block := range rpc.Result.Content {
		if block.Type == "text" {
			text.WriteString(block.Text)
		}
	}
	if text.Len() == 0 {
		w.WriteHeader(502)
		json.NewEncoder(w).Encode(map[string]any{"error": "missing completion, check settlement before retry", "settlement": c})
		return
	}
	completion(w, alias, text.String(), &c)
}
func completion(w http.ResponseWriter, alias, answer string, c *charge) {
	out := map[string]any{"object": "chat.completion", "model": alias, "choices": []any{map[string]any{"index": 0, "message": message{"assistant", answer}}}}
	if c != nil {
		out["settlement"] = c
	}
	json.NewEncoder(w).Encode(out)
}

func (g generation) budget(n int) int {
	if n != 0 {
		return n
	}
	if g.Mode == "reasoning" || g.Effort != "" {
		return 1024
	}
	return 384
}

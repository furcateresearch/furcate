package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSettlementIsolation(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("wrong backend") }))
	defer other.Close()
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			fmt.Fprint(w, `{"data":[{"id":"id2","model_id":"mini","status":"online","input_modalities":["text"],"output_modalities":["text"],"max_output_tokens":256}]}`)
			return
		}
		hits.Add(1)
		var rpc struct {
			Method string
			Params map[string]json.RawMessage
		}
		if r.URL.Path != "/" || json.NewDecoder(r.Body).Decode(&rpc) != nil || rpc.Method != "tenzro_chat" || string(rpc.Params["model"]) != `"id2"` {
			t.Error("invalid rpc")
		}
		p := rpc.Params
		if len(p["mode"]) != 0 || len(p["settlement"]) != 0 {
			t.Error("routing options escaped")
		}
		charge := `{"via":"ledger","status":"pending","tx_hash":"tx","amount":"31"}`
		if len(p["payment"]) != 0 {
			if len(p["channel_voucher"]) != 0 || string(p["enable_thinking"]) != "false" {
				t.Error("wrong payment")
			}
		} else {
			if !strings.Contains(string(p["channel_voucher"]), "10000000000000000001") || string(p["reasoning_effort"]) != `"high"` || string(p["enable_thinking"]) != "true" {
				t.Error("voucher damaged")
			}
			charge = `{"via":"channel","status":"settled","reference":"receipt","amount_wei":"29"}`
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"settlement":%s,"content":[{"type":"thinking","text":"private"},{"type":"text","text":"ok"}]}}`, charge)
	}))
	defer a.Close()
	cfg := config(t, other.URL, a.URL)
	cfg.Backends[1].SettlementRoute = "private"
	cfg.Backends[1].TenzroModel = "mini"
	p, e := newPool(cfg)
	if e != nil {
		t.Fatal(e)
	}
	one := `{"model":"local","messages":[{"role":"user","content":"test"}],"max_tokens":100,"mode":"fast","settlement":{"route":"private","mode":"per_request","payment":{"payer":"a","payment_id":"b","authorization":"opaque"}}}`
	many := `{"model":"local","messages":[{"role":"user","content":"test"}],"max_tokens":100,"mode":"reasoning","reasoning_effort":"high","settlement":{"route":"private","mode":"session","channel_voucher":{"escrow_id":"a","cumulative_amount":10000000000000000001,"public_key":"b","signature":"c"}}}`
	for _, bad := range []string{strings.Replace(one, "private", "absent", 1), strings.Replace(one, "fast", "auto", 1), strings.Replace(many, "reasoning\"", "fast\"", 1), strings.Replace(many, "session", "per_request", 1), strings.Replace(one, `"payment":`, `"channel_voucher":{},"payment":`, 1)} {
		if call(p, bad, secret).Code != 400 {
			t.Fatal("invalid options accepted")
		}
	}
	for body, want := range map[string]string{one: "pending", many: "settled"} {
		res := call(p, body, secret)
		if res.Code != 200 || !strings.Contains(res.Body.String(), want) || strings.Contains(res.Body.String(), "private") {
			t.Fatal(res.Body)
		}
	}
	if hits.Load() != 2 {
		t.Fatal("unexpected RPC count")
	}
}
func TestInvalidSettlementResults(t *testing.T) {
	s := settlement{Mode: "session"}
	for _, raw := range []string{`{}`, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`, `{"jsonrpc":"2.0","id":1,"result":{"settlement":{"via":"ledger","status":"settled","tx_hash":"tx","amount":"31"}}}`} {
		w := httptest.NewRecorder()
		s.respond(w, []byte(raw), "test")
		if w.Code != 502 {
			t.Fatal("unconfirmed payment")
		}
	}
}
func TestOriginBoundSession(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	d := filepath.Join(home, ".tenzro")
	if e := os.Mkdir(d, 0700); e != nil {
		t.Fatal(e)
	}
	cfg := fmt.Sprintf(`{"access_token":"fake","access_token_rpc":"http://127.0.0.1:8545","access_token_expires_at":%d,"dpop_bound":true}`, time.Now().Unix()+123)
	if e := os.WriteFile(filepath.Join(d, "config.json"), []byte(cfg), 0600); e != nil {
		t.Fatal(e)
	}
	n := worker{origin: "http://127.0.0.1:8545"}
	r := httptest.NewRequest("POST", "http://127.0.0.1:8546/", nil)
	if n.proof(r) == nil || r.Header.Get("Authorization") != "" {
		t.Fatal("session crossed origins")
	}
}

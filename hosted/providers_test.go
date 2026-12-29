package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func apiCall(p *pool, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+secret)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}
func TestPrivatePool(t *testing.T) {
	upstream := "upstream-only-0000000000000000000000"
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstream {
			t.Error("wrong credential")
		}
		switch r.URL.Path {
		case "/endpoint/models":
			fmt.Fprint(w, `{"data":[{"id":"private-llm","kind":"chat"}]}`)
		case "/endpoint/chat/completions":
			var body struct{ Model string }
			json.NewDecoder(r.Body).Decode(&body)
			if body.Model != "private-llm" {
				t.Error("alias not translated")
			}
			fmt.Fprint(w, `{"model":"private-llm","choices":[{"message":{"content":"ok"}}]}`)
		case "/kinds":
			if r.URL.Query().Get("pool") != "private-pool" {
				t.Error("wrong pool")
			}
			fmt.Fprint(w, `{"pool":"private-pool","live_machines":2,"kinds":{"render":{},"private-kind":{}}}`)
		case "/pools/private-pool/workers":
			fmt.Fprint(w, `{"workers":[{"live":true,"slots":3,"running":1,"kinds":["render"],"caps":{"cores":16,"host":"private-address","node":{"ready":{"render":["sample"]}}}},{"live":true,"slots":8,"kinds":["render"],"caps":{"node":{"draining":true}}}]}`)
		case "/jobs/job_5/cancel":
			if r.Method != "POST" {
				t.Error("wrong cancel method")
			}
			fmt.Fprint(w, `{"id":"job_5","pool":"private-pool","kind":"render","state":"cancelled"}`)
		case "/jobs/other":
			fmt.Fprint(w, `{"id":"other","pool":"other","kind":"render","state":"running"}`)
		case "/jobs", "/jobs/job_5":
			if r.Method == "POST" {
				var body map[string]any
				json.NewDecoder(r.Body).Decode(&body)
				if body["pool"] != "private-pool" || body["idempotency_key"] != "key1" {
					t.Error(body)
				}
			}
			fmt.Fprint(w, `{"id":"job_5","pool":"private-pool","kind":"render","state":"queued","params":{"secret":"private"}}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer a.Close()
	cfg := config(t, a.URL)
	b := &cfg.Backends[0]
	b.IpnopsModels = map[string]string{"local": "private-llm"}
	b.PoolID = "private-pool"
	b.Kinds = []string{"render"}
	b.Inventory = true
	b.TokenFile = filepath.Join(t.TempDir(), "token")
	if e := os.WriteFile(b.TokenFile, []byte(upstream), 0600); e != nil {
		t.Fatal(e)
	}
	p, e := newPool(cfg)
	if e != nil {
		t.Fatal(e)
	}
	reply := call(p, request, secret)
	if reply.Code != 200 || strings.Contains(reply.Body.String(), "private") {
		t.Fatal(reply.Body)
	}
	snapshot := apiCall(p, "GET", "/v1/compute", "").Body.String()
	if strings.Contains(snapshot, "private") || !strings.Contains(snapshot, `"free":2`) || strings.Contains(snapshot, `"slots":8`) {
		t.Fatal(snapshot)
	}
	job := `{"kind":"render","idempotency_key":"key1","max_seconds":10}`
	if apiCall(p, "POST", "/v1/jobs/lab", job).Code != 404 {
		t.Fatal("job route enabled implicitly")
	}
	b.JobRoute = "lab"
	b.JobTimeout = 15
	p, e = newPool(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if apiCall(p, "POST", "/v1/jobs/lab/job_5/cancel", "").Code != 400 {
		t.Fatal("implicit cancel")
	}
	b.JobCancel = true
	p, e = newPool(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if apiCall(p, "POST", "/v1/jobs/lab/other/cancel", "").Code != 403 || !strings.Contains(apiCall(p, "POST", "/v1/jobs/lab/job_5/cancel", "").Body.String(), "cancelled") {
		t.Fatal("cancel scope")
	}
	for _, bad := range []string{strings.Replace(job, "render", "other", 1), strings.Replace(job, "10", "16", 1), strings.Replace(job, "{", `{"pool":"other",`, 1)} {
		if apiCall(p, "POST", "/v1/jobs/lab", bad).Code != 400 {
			t.Fatal(bad)
		}
	}
	for _, w := range []*httptest.ResponseRecorder{apiCall(p, "POST", "/v1/jobs/lab", job), apiCall(p, "GET", "/v1/jobs/lab/job_5", "")} {
		if w.Code != 200 || strings.Contains(w.Body.String(), "private") {
			t.Fatal(w.Body)
		}
	}
}
func TestLocalLoadOnly(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			fmt.Fprint(w, `{"data":[{"id":"uuid","model_id":"mini","endpoint_id":"private","status":"online","input_modalities":["text"],"output_modalities":["text"]}]}`)
			return
		}
		fmt.Fprint(w, `{"result":{"providers":[{"source":"network","endpoint_id":"private","status":"active","model_load":[{"model_id":"mini","max_concurrent":99}]},{"source":"local","endpoint_id":"private","status":"active","model_load":[{"model_id":"mini","max_concurrent":3},{"model_id":"secret","max_concurrent":4}]}]}}`)
	}))
	defer a.Close()
	cfg := config(t, a.URL)
	cfg.Backends[0].TenzroModels = map[string]string{"local": "mini"}
	p, e := newPool(cfg)
	if e != nil {
		t.Fatal(e)
	}
	text := apiCall(p, "GET", "/v1/compute", "").Body.String()
	if !strings.Contains(text, `"max_concurrent":3`) || strings.Contains(text, "99") || strings.Contains(text, "private") || strings.Contains(text, "secret") {
		t.Fatal(text)
	}
}

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNativeCordonFencesHostedWork(t *testing.T) {
	var posts atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}]}`)
	}))
	defer model.Close()
	var reply atomic.Value
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" || r.Header.Get("Authorization") != "" {
			t.Error("wrong health request")
		}
		fmt.Fprint(w, reply.Load().(string))
	}))
	c := config(t, model.URL)
	c.NodeHealth = health.URL + "/healthz"
	p, err := newPool(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"state":"active"}`, `{"state":"cordoned","accepts_work":true}`, `{"state":"active","accepts_work":false}`, "broken"} {
		reply.Store(body)
		if call(p, request, secret).Code != 503 || !strings.Contains(apiCall(p, "GET", "/v1/capabilities", "").Body.String(), `"available_slots":0`) {
			t.Fatal(body)
		}
	}
	reply.Store(`{"state":"active","accepts_work":true}`)
	if call(p, request, secret).Code != 200 {
		t.Fatal("active node refused")
	}
	health.Close()
	if call(p, request, secret).Code != 503 || posts.Load() != 1 {
		t.Fatal("forwarded while closed")
	}
	if nodeHealthURL("http://machine/healthz") || nodeHealthURL("http://127.0.0.1:7616/healthz?x=y") {
		t.Fatal("nonlocal or ambiguous health check")
	}
}

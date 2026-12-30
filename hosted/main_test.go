package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const secret = "test-key-0000000000000000000000000000"
const request = `{"model":"local","messages":[{"role":"user","content":"test"}],"max_tokens":200,"temperature":0,"chat_template_kwargs":{"enable_thinking":false}}`

func config(t *testing.T, urls ...string) Config {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	if e := os.WriteFile(file, []byte(secret), 0600); e != nil {
		t.Fatal(e)
	}
	c := Config{Listen: "127.0.0.1:9111", TokenFile: file, Model: "local"}
	for _, u := range urls {
		c.Backends = append(c.Backends, Backend{URL: u, Slots: 1})
	}
	return c
}
func call(p *pool, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", chat, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}
func TestRoute(t *testing.T) {
	server := func(id string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != chat || r.Header.Get("Authorization") != "" {
				t.Error("wrong route or credentials forwarded")
			}
			fmt.Fprintf(w, `{"choices":[{"message":{"content":"%s"}}]}`, id)
		}))
	}
	a, b := server("east"), server("west")
	defer a.Close()
	defer b.Close()
	p, e := newPool(config(t, a.URL, b.URL))
	if e != nil {
		t.Fatal(e)
	}
	if call(p, request, "bad").Code != 401 {
		t.Fatal("missing authentication")
	}
	for _, bad := range []string{request + "{}", strings.Replace(request, "local", "other", 1), strings.Replace(request, "200", "9000", 1), strings.Replace(request, `"test"`, `{"url":"file:///x"}`, 1)} {
		if call(p, bad, secret).Code != 400 {
			t.Fatal("invalid request admitted")
		}
	}
	for _, region := range []string{"east", "west", "east"} {
		w := call(p, request, secret)
		if w.Code != 200 || !strings.Contains(w.Body.String(), region) {
			t.Fatal(w.Body.String())
		}
	}
}
func TestCapacityAndBackoff(t *testing.T) {
	p, e := newPool(config(t, "http://127.0.0.1:9001"))
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	winners := make(chan *worker, 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := p.acquire(time.Now(), "local", 1); w != nil {
				winners <- w
			}
		}()
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatal("overbooked")
	}
	if call(p, request, secret).Code != 503 {
		t.Fatal("no backpressure")
	}
	p.release(<-winners, true)
	if p.acquire(time.Now(), "local", 1) != nil || p.acquire(time.Now().Add(time.Minute), "local", 1) == nil {
		t.Fatal("backoff")
	}
}
func TestRefuseUnprotectedPeer(t *testing.T) {
	for _, u := range []string{"http://example.org:9000", "https://example.org", "file:///tmp/x", "http://127.0.0.1:9111"} {
		if _, e := newPool(config(t, u)); e == nil {
			t.Fatal(u)
		}
	}
}
func TestRedirectAndNoReplay(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", 307) }))
	defer a.Close()
	p, e := newPool(config(t, a.URL))
	if e != nil {
		t.Fatal(e)
	}
	if call(p, request, secret).Code != 502 {
		t.Fatal("redirect accepted")
	}
}

func TestTenzroDiscoveryAndTranslation(t *testing.T) {
	for _, mode := range []string{"tenzro-key", "bearer"} {
		t.Run(mode, func(t *testing.T) {
			upstream := "upstream-only-0000000000000000000000"
			a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "tenzro-key" && (r.Header.Get("X-Tenzro-Api-Key") != upstream || r.Header.Get("Authorization") != "") {
					t.Error("wrong key")
				}
				if mode == "bearer" && r.Header.Get("Authorization") != "Bearer "+upstream {
					t.Error("wrong bearer")
				}
				if r.URL.Path == "/v1/models" {
					fmt.Fprint(w, `{"data":[{"id":"id1","model_id":"mini","status":"offline"},{"id":"id2","model_id":"mini","status":"online","input_modalities":["text"],"output_modalities":["text"],"max_output_tokens":256}]}`)
					return
				}
				var req struct{ Model string }
				if r.URL.Path != chat || json.NewDecoder(r.Body).Decode(&req) != nil || req.Model != "id2" {
					t.Error("wrong Tenzro model")
				}
				fmt.Fprint(w, `{"choices":[{"message":{"content":"READY"}}]}`)
			}))
			defer a.Close()
			cfg := config(t, a.URL)
			b := &cfg.Backends[0]
			b.TenzroModel = "mini"
			b.Auth = mode
			b.TokenFile = filepath.Join(t.TempDir(), "upstream")
			if e := os.WriteFile(b.TokenFile, []byte(upstream), 0600); e != nil {
				t.Fatal(e)
			}
			p, e := newPool(cfg)
			if e != nil {
				t.Fatal(e)
			}
			if call(p, request, secret).Code != 200 {
				t.Fatal("failed chat")
			}
			if call(p, strings.Replace(request, "200", "300", 1), secret).Code != 400 {
				t.Fatal("output cap ignored")
			}
			b.TenzroModel = "id1"
			if _, e := newPool(cfg); e == nil {
				t.Fatal("offline target accepted")
			}
		})
	}
}

func TestObserverCannotInferOrSubmitJobs(t *testing.T) {
	c := config(t, "http://127.0.0.1:9888")
	c.ObserverFile = c.TokenFile
	if _, err := newPool(c); err == nil {
		t.Fatal("duplicate key")
	}
	c.ObserverFile = filepath.Join(t.TempDir(), "viewer")
	key := "viewer" + secret
	if e := os.WriteFile(c.ObserverFile, []byte(key), 0600); e != nil {
		t.Fatal(e)
	}
	p, e := newPool(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{chat, "/v1/jobs/test", "/v1/jobs/test/id/cancel", "/v1/capabilities"} {
		method := "POST"
		if path == "/v1/capabilities" {
			method = "GET"
		}
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if method == "POST" && w.Code != 403 || method == "GET" && (w.Code != 200 || w.Header().Get("X-Furcate-Access") != "observe") {
			t.Fatal(path, w.Code)
		}
	}
}

func TestCanonicalBackendIdentity(t *testing.T) {
	for _, port := range []string{"", "0", "65536"} {
		if _, err := newPool(config(t, "http://127.0.0.1:"+port)); err == nil {
			t.Fatal("invalid port accepted")
		}
	}
	for _, pair := range [][2]string{
		{"https://Example.test", "https://example.test.:443/"},
		{"http://127.0.0.1:8123", "http://127.0.0.1:08123/"},
		{"http://[::1]:8123", "http://[0:0:0:0:0:0:0:1]:8123"},
	} {
		c := config(t, pair[0], pair[1])
		if strings.HasPrefix(pair[0], "https:") {
			path := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(path, []byte(strings.Repeat("a", 32)), 0600); err != nil {
				t.Fatal(err)
			}
			for i := range c.Backends {
				c.Backends[i].TokenFile = path
			}
		}
		if _, err := newPool(c); err == nil || !strings.Contains(err.Error(), "duplicate backend") {
			t.Fatalf("expected duplicate for %v, got %v", pair, err)
		}
	}
	if _, err := newPool(config(t, "http://127.0.0.1:09111")); err == nil {
		t.Fatal("gateway loop")
	}
	if _, err := newPool(config(t, "http://127.0.0.1:8101", "http://127.0.0.1:8102")); err != nil {
		t.Fatal(err)
	}
}

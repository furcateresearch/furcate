package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCatalogRecovery(t *testing.T) {
	var reads, posts atomic.Int32
	var mode atomic.Int32
	entered, resume := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == chat {
			posts.Add(1)
			fmt.Fprint(w, `{"model":"new","choices":[{"message":{"content":"ok"}}]}`)
			return
		}
		reads.Add(1)
		switch mode.Load() {
		case 0:
			w.WriteHeader(503)
			return
		case 1:
			close(entered)
			<-resume
		case 2:
			fmt.Fprint(w, `{"data":[]}`)
			return
		}
		fmt.Fprint(w, `{"data":[{"id":"new","model_id":"mini","status":"online","input_modalities":["text"],"output_modalities":["text"]}]}`)
	}))
	defer server.Close()
	c := config(t, server.URL)
	c.Backends[0].TenzroModels = map[string]string{"remote": "mini"}
	c.Refresh = 30
	if _, e := newPool(c); e == nil {
		t.Fatal("strict startup succeeded")
	}
	c.Partial = true
	if _, e := newPool(c); e == nil {
		t.Fatal("no healthy fallback")
	}
	c.Backends = append(c.Backends, Backend{URL: "http://127.0.0.1:9102", Slots: 1})
	p, e := newPool(c)
	if e != nil {
		t.Fatal(e)
	}
	body := strings.Replace(request, "local", "remote", 1)
	if call(p, body, secret).Code != 503 || reads.Load() != 3 {
		t.Fatal("unavailable catalog retried early")
	}
	expireCatalog := func() { p.nodes[0].expires = time.Now().Add(-time.Second) }
	expireCatalog()
	if call(p, body, "no").Code != 401 || reads.Load() != 3 {
		t.Fatal("anonymous discovery")
	}
	mode.Store(1)
	done := make(chan int, 1)
	go func() { done <- call(p, body, secret).Code }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(resume)
		t.Fatal("no catalog refresh")
	}
	var wg sync.WaitGroup
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if call(p, body, secret).Code != 503 {
				t.Error("did not apply backpressure")
			}
			aliases, _, _, missing := p.capabilities()
			if len(aliases) != 1 || aliases[0] != "local" || missing != 1 {
				t.Error("expired catalog remained visible")
			}
		}()
	}
	wg.Wait()
	close(resume)
	if code := <-done; code != 200 || reads.Load() != 4 || posts.Load() != 1 {
		t.Fatalf("status %d reads %d posts %d", code, reads.Load(), posts.Load())
	}
	w, b, _ := p.reserve(time.Now(), "remote", 1, "")
	if w == nil || b.ID != "new" {
		t.Fatal("no recovered mapping")
	}
	mode.Store(2)
	expireCatalog()
	if call(p, body, secret).Code != 503 || posts.Load() != 1 || reads.Load() != 5 {
		t.Fatal("stale mapping or replay")
	}
	p.release(w, false)
	if strings.Contains(apiCall(p, "GET", "/v1/models", "").Body.String(), "remote") {
		t.Fatal("stale alias advertised")
	}
	c.Backends[0].TenzroModels = map[string]string{"remote": ""}
	if _, err := newPool(c); err == nil {
		t.Fatal("partial startup hid invalid configuration")
	}
}

func TestSharedMachineCapacity(t *testing.T) {
	c := config(t, "http://127.0.0.1:9001", "http://127.0.0.1:9002")
	for i := range c.Backends {
		c.Backends[i].MachineID = "shared"
		c.Backends[i].MachineSlots = 1
	}
	p, e := newPool(c)
	if e != nil {
		t.Fatal(e)
	}
	w := p.acquire(time.Now(), "local", 1)
	_, slots, free, _ := p.capabilities()
	if w == nil || slots != 1 || free != 0 || p.acquire(time.Now(), "local", 1) != nil {
		t.Fatal("overbooked machine")
	}
	p.release(w, true)
	if next := p.acquire(time.Now(), "local", 1); next == nil || next == w {
		t.Fatal("other provider cannot use released slot")
	}
	c.Backends[1].MachineSlots = 2
	if _, e := newPool(c); e == nil {
		t.Fatal("inconsistent capacity")
	}
}

func TestGatewayRotation(t *testing.T) {
	c := config(t, "http://127.0.0.1:9001")
	c.ObserverFile = c.TokenFile + ".reader"
	if err := os.WriteFile(c.ObserverFile, []byte("reader"+secret), 0600); err != nil {
		t.Fatal(err)
	}
	c.Backends[0].TokenFile = c.ObserverFile
	if _, e := newPool(c); e == nil {
		t.Fatal("observer reused upstream")
	}
	c.Backends[0].TokenFile = ""
	p, e := newPool(c)
	if e != nil {
		t.Fatal(e)
	}
	if err := os.WriteFile(c.TokenFile, []byte("rotated"+secret), 0600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{secret, "rotated" + secret} {
		if call(p, request, key).Code != 401 {
			t.Fatal("rotation did not fence gateway")
		}
	}
}

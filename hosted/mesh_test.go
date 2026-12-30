package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRemoteWorkerAuthority(t *testing.T) {
	l := setup(t)
	check := func(san, token, path string, expected int) {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader("null"))
		if san != "" {
			r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{san}, NotAfter: time.Now().Add(time.Hour)}}}}
		}
		r.Header.Set("Authorization", "Bearer "+l.keys[token])
		rec := httptest.NewRecorder()
		l.c.fromWorker(rec, r)
		if rec.Code != expected {
			t.Fatalf("%s %s: %d", san, path, rec.Code)
		}
	}
	check("", "a", "/v1/claim", 403)
	check("a", "b", "/v1/claim", 403)
	check("a", "author", "/v1/claim", 403)
	check("a", "a", "/v1/tasks", 404)
	check("a", "a", "/v1/claim", 204)
}
func TestPrivateWorkerListener(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:80", "[::]:8080", "host:123", "10.0.0.1:8080", "100.64.0.2:0", "100.128.0.1:123"} {
		if tailAddress(bad) {
			t.Fatal(bad)
		}
	}
	if !tailAddress("100.64.0.2:443") || !tailAddress("[fd7a:115c:a1e0::12]:444") {
		t.Fatal("tailnet address refused")
	}
	w := executorConfig{Site: "site", Name: "worker", Controllers: []string{"http://127.0.0.1:9999"}, Mesh: &meshKeys{}}
	if w.validate() == nil {
		t.Fatal("TLS downgrade")
	}
}

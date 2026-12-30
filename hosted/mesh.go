package main

import (
	"crypto/hmac"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

// Dedicated trust roots, never installed into the machine's system trust store.
type meshKeys struct {
	CA   string `json:"ca_file"`
	Cert string `json:"cert_file"`
	Key  string `json:"key_file"`
}
type workerListener struct {
	Listen string `json:"listen"`
	meshKeys
}

func (m meshKeys) config(server bool) (*tls.Config, error) {
	ca, err := os.ReadFile(m.CA)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid cluster CA")
	}
	pair, err := tls.LoadX509KeyPair(m.Cert, m.Key)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
	} else {
		cfg.RootCAs = roots
	}
	return cfg, nil
}

func tailAddress(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Port() != 0 && ap.Addr().Zone() == "" && (netip.MustParsePrefix("100.64.0.0/10").Contains(ap.Addr()) || netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(ap.Addr()))
}

// Only a worker whose verified leaf identity and bearer both match can
// claim or report. No task, observer, or approval routes on this socket.
func (c *controller) fromWorker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || (r.URL.Path != "/v1/claim" && r.URL.Path != "/v1/confirm" && r.URL.Path != "/v1/receipt") {
		fail(w, 404, "unsupported operation")
		return
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		cert := r.TLS.VerifiedChains[0][0]
		if len(cert.DNSNames) == 1 && !time.Now().After(cert.NotAfter) {
			for _, p := range c.cfg.Principals {
				if p.Role == "worker" && cert.DNSNames[0] == p.Name && hmac.Equal([]byte("Bearer "+p.key), []byte(r.Header.Get("Authorization"))) {
					c.ServeHTTP(w, r)
					return
				}
			}
		}
	}
	fail(w, 403, "worker identity required")
}

func (c *controller) workerServer() (*http.Server, net.Listener, error) {
	m := c.cfg.WorkerListener
	if !tailAddress(m.Listen) {
		return nil, nil, errors.New("worker listener needs a numeric tailnet address and port")
	}
	cfg, err := m.config(true)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("tcp", m.Listen)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(c.fromWorker), TLSConfig: cfg, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	return srv, ln, nil
}

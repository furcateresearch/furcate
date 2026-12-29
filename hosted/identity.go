package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Only the operator-specified CLI sees its own existing node session. Proofs
// are short lived, bound to method, URL and token, and never cached or logged.
func (n *worker) proof(r *http.Request) error {
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	raw, e := os.ReadFile(filepath.Join(home, ".tenzro", "config.json"))
	if e != nil {
		return errors.New("no local session")
	}
	var session struct {
		Key    string `json:"access_token"`
		Origin string `json:"access_token_rpc"`
		Expiry int64  `json:"access_token_expires_at"`
		Bound  bool   `json:"dpop_bound"`
	}
	if json.Unmarshal(raw, &session) != nil || !session.Bound || session.Key == "" || session.Expiry <= time.Now().Unix() || session.Origin != n.origin || r.URL.Scheme+"://"+r.URL.Host != session.Origin || !loopback(r.URL.Host) {
		return errors.New("require a current DPoP session for this exact local origin")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.cli, "auth", "dpop-proof", "--method", r.Method, "--url", r.URL.String(), "--quiet")
	cmd.Env = append(os.Environ(), "TENZRO_BEARER_JWT="+session.Key)
	result, e := cmd.Output()
	proof := strings.TrimSpace(string(result))
	if e != nil || strings.Count(proof, ".") != 2 || strings.ContainsAny(proof, " \t\r\n") {
		return errors.New("could not create request proof")
	}
	r.Header.Set("Authorization", "DPoP "+session.Key)
	r.Header.Set("DPoP", proof)
	return nil
}

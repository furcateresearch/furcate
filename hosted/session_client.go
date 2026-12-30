package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Read instructions from stdin. Keep credentials and prompts out of argv.
type sessionClient struct {
	Controller string `json:"controller"`
	TokenFile  string `json:"token_file"`
}

func (cfg sessionClient) run(args []string, in io.Reader, out io.Writer) error {
	usage := errors.New("expected start ID LEAD DEADLINE, status ID, reply ID STEP or cancel ID")
	if len(args) < 2 || !identifier.MatchString(args[1]) || !validOrigin(cfg.Controller) {
		return usage
	}
	method, path := "POST", "/v1/sessions/"+args[1]
	var body any
	switch args[0] {
	case "status", "cancel":
		if len(args) != 2 {
			return usage
		}
		if args[0] == "status" {
			method = "GET"
		} else {
			path += "/cancel"
		}
	case "start", "reply":
		if args[0] == "start" && (len(args) != 4 || !identifier.MatchString(args[2])) || args[0] == "reply" && len(args) != 3 {
			return usage
		}
		number, err := strconv.ParseInt(args[len(args)-1], 10, 64)
		if err != nil || number < 1 {
			return usage
		}
		data, err := io.ReadAll(io.LimitReader(in, 387))
		text := strings.TrimSpace(string(data))
		if err != nil || len(data) > 386 || !short(text) {
			return errors.New("expected up to 384 bytes of text on stdin")
		}
		if args[0] == "start" {
			path = "/v1/sessions"
			body = sessionRequest{ID: args[1], Lead: args[2], Goal: text, Deadline: number}
		} else {
			path += "/reply"
			body = map[string]any{"step": number, "text": text}
		}
	default:
		return usage
	}
	key, err := token(cfg.TokenFile)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(body)
	if body == nil {
		raw = nil
	}
	req, err := http.NewRequest(method, cfg.Controller+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	h := &http.Client{Timeout: 16 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer h.CloseIdleConnections()
	res, err := h.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 && res.StatusCode != 201 {
		return fmt.Errorf("session request returned %d, check status before retrying", res.StatusCode)
	}
	var v session
	if json.NewDecoder(io.LimitReader(res.Body, 128<<10)).Decode(&v) != nil || v.ID != args[1] || v.Author == "" {
		return errors.New("invalid session response")
	}
	return json.NewEncoder(out).Encode(v)
}

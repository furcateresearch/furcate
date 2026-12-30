package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The whole bounded site ledger changes in one transaction. A successful CAS,
// never a controller's local clock, grants exclusive publication of results.
type ledger struct {
	db         *bolt.DB
	urls       []string
	client     *http.Client
	key        string
	credential string
	first      atomic.Uint32
}
type snapshot struct {
	Sessions map[string]*session `json:"sessions,omitempty"`
	Revision int64               `json:"revision"`
	Jobs     map[string]*task    `json:"jobs"`
}

var bucket = []byte("tasks")
var conflict = errors.New("concurrent update")

func validOrigin(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.Path == "" && (u.Scheme == "https" || u.Scheme == "http" && loopback(u.Host))
}
func openLedger(c controlConfig) (*ledger, error) {
	if !identifier.MatchString(c.Site) || (c.Database == "") == (len(c.Etcd) == 0) {
		return nil, errors.New("specify site and exactly one of database or etcd")
	}
	l := &ledger{key: "/furcate/v1/" + c.Site + "/tasks"}
	if c.Database != "" {
		db, e := bolt.Open(c.Database, 0600, &bolt.Options{Timeout: time.Second})
		if e != nil {
			return nil, e
		}
		l.db = db
		return l, nil
	}
	if c.EtcdToken != "" {
		k, e := token(c.EtcdToken)
		if e != nil {
			return nil, e
		}
		l.credential = k
	}
	for _, addr := range c.Etcd {
		if !validOrigin(addr) || (!strings.HasPrefix(addr, "http://") && l.credential == "") {
			return nil, errors.New("require loopback etcd or authenticated HTTPS")
		}
	}
	l.urls = c.Etcd
	l.client = &http.Client{Timeout: 2200 * time.Millisecond, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return l, nil
}
func (l *ledger) close() {
	if l.db != nil {
		l.db.Close()
	} else {
		l.client.CloseIdleConnections()
	}
}
func (l *ledger) call(ctx context.Context, path string, body any, result any) error {
	data, e := json.Marshal(body)
	if e != nil {
		return e
	}
	start := int(l.first.Load())
	for j := range l.urls {
		idx := (start + j) % len(l.urls)
		req, e := http.NewRequestWithContext(ctx, "POST", l.urls[idx]+"/v3/kv/"+path, bytes.NewReader(data))
		if e != nil {
			return e
		}
		req.Header.Set("Content-Type", "application/json")
		if l.credential != "" {
			req.Header.Set("Authorization", l.credential)
		}
		resp, e := l.client.Do(req)
		if e != nil {
			continue
		}
		raw, e := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		if resp.StatusCode == 200 && e == nil && json.Unmarshal(raw, result) == nil {
			l.first.Store(uint32(idx))
			return nil
		}
	}
	return errors.New("quorum unavailable")
}
func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func (l *ledger) read(ctx context.Context) (snapshot, error) {
	s := snapshot{Sessions: map[string]*session{}, Jobs: map[string]*task{}}
	if l.db != nil {
		e := l.db.View(func(tx *bolt.Tx) error {
			b := tx.Bucket(bucket)
			if b == nil {
				return nil
			}
			v := b.Get([]byte(l.key))
			if v == nil {
				return nil
			}
			return json.Unmarshal(v, &s)
		})
		return s, e
	}
	var res struct {
		Header json.RawMessage
		Kvs    []struct {
			Value string
			Mod   string `json:"mod_revision"`
		}
	}
	if e := l.call(ctx, "range", map[string]string{"key": encode([]byte(l.key))}, &res); e != nil {
		return s, e
	}
	if len(res.Header) == 0 {
		return s, errors.New("missing etcd header")
	}
	if len(res.Kvs) == 0 {
		return s, nil
	}
	v := res.Kvs[0]
	data, e := base64.StdEncoding.DecodeString(v.Value)
	if e != nil {
		return s, e
	}
	if e = json.Unmarshal(data, &s); e != nil {
		return s, e
	}
	s.Revision, e = strconv.ParseInt(v.Mod, 10, 64)
	return s, e
}
func (l *ledger) commit(ctx context.Context, s snapshot) error {
	before := s.Revision
	s.Revision++
	data, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if len(data) > 768*1024 {
		return errors.New("site ledger full")
	}
	if l.db != nil {
		return l.db.Update(func(tx *bolt.Tx) error {
			b, err := tx.CreateBucketIfNotExists(bucket)
			if err != nil {
				return err
			}
			var prev struct{ Revision int64 }
			if raw := b.Get([]byte(l.key)); raw != nil {
				if err = json.Unmarshal(raw, &prev); err != nil {
					return err
				}
			}
			if prev.Revision != before {
				return conflict
			}
			return b.Put([]byte(l.key), data)
		})
	}
	key := encode([]byte(l.key))
	body := map[string]any{"compare": []any{map[string]any{"key": key, "target": "MOD", "result": "EQUAL", "mod_revision": fmt.Sprint(before)}}, "success": []any{map[string]any{"request_put": map[string]string{"key": key, "value": encode(data)}}}}
	var result struct {
		Succeeded bool
		Header    json.RawMessage
	}
	if e = l.call(ctx, "txn", body, &result); e != nil {
		return e
	}
	if len(result.Header) == 0 {
		return errors.New("invalid transaction response")
	}
	if !result.Succeeded {
		return conflict
	}
	return nil
}

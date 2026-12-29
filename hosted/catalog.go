package main

import (
	"context"
	"slices"
	"sync"
	"time"
)

// All mutable scheduling state is protected by pool.mu. Published bindings
// are immutable. Requests keep their selected binding across catalog changes.
type machine struct {
	limit, busy int
}

func (p *pool) refresh(alias string) {
	if p.interval == 0 {
		return
	}
	var due []*worker
	var pending []<-chan struct{}
	p.mu.Lock()
	now := time.Now()
	for _, n := range p.nodes {
		if len(n.targets) == 0 || now.Before(n.expires) || (alias != "" && n.targets[alias] == "") {
			continue
		}
		if n.refreshing != nil {
			// Inventory readers share one snapshot. Chat can take a healthy
			// interchangeable replica immediately, or fail with backpressure.
			if alias == "" {
				pending = append(pending, n.refreshing)
			}
			continue
		}
		n.refreshing = make(chan struct{})
		n.bindings = nil
		due = append(due, n)
	}
	p.mu.Unlock()
	if len(due) == 0 && len(pending) == 0 {
		return
	}

	// Bound the entire batch. One caller disconnecting must not invalidate
	// the catalog for everyone else. Limit each batch to four concurrent reads.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	queue := make(chan *worker, len(due))
	for _, n := range due {
		queue <- n
	}
	close(queue)
	for range min(4, len(due)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range queue {
				bindings, err := n.discover(ctx, p.client)
				p.mu.Lock()
				if err == nil {
					n.bindings = bindings
				}
				n.expires = time.Now().Add(p.interval)
				close(n.refreshing)
				n.refreshing = nil
				p.mu.Unlock()
			}
		}()
	}
	wg.Wait()
	for _, ready := range pending {
		select {
		case <-ready:
		case <-ctx.Done():
			return
		}
	}
}

func (n *worker) active(now time.Time) bool {
	return len(n.bindings) > 0 && (n.expires.IsZero() || now.Before(n.expires))
}

func (p *pool) capabilities() ([]string, int, int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	aliases := []string{}
	seen := map[string]bool{}
	type counts struct{ total, free int }
	groups := map[*machine]counts{}
	unavailable := 0
	for _, n := range p.nodes {
		if !n.active(now) {
			if len(n.targets) > 0 {
				unavailable++
			}
			continue
		}
		for alias := range n.bindings {
			if !seen[alias] {
				aliases = append(aliases, alias)
				seen[alias] = true
			}
		}
		c := groups[n.machine]
		c.total += n.slots
		if !now.Before(n.retryAfter) {
			c.free += n.slots - n.busy
		}
		groups[n.machine] = c
	}
	total, free := 0, 0
	for m, c := range groups {
		if m != nil {
			c.total = min(c.total, m.limit)
			c.free = min(c.free, m.limit-m.busy)
		}
		total += c.total
		free += c.free
	}
	slices.Sort(aliases)
	return aliases, total, free, unavailable
}

func (p *pool) snapshot() []worker {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]worker, len(p.nodes))
	now := time.Now()
	for i, n := range p.nodes {
		out[i] = *n
		if !n.active(now) {
			out[i].bindings = nil
		}
	}
	return out
}

package detector

import (
	"net/http"
	"sync"
	"sync/atomic"
)

type budgetTransport struct {
	base     http.RoundTripper
	count    atomic.Int64
	limit    int64
	mu       sync.Mutex
	reserved int64
}

func (b *budgetTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	if b.count.Load() >= b.limit-b.reserved {
		b.mu.Unlock()
		return nil, ErrRequestBudget
	}
	b.count.Add(1)
	b.mu.Unlock()
	return b.base.RoundTrip(r)
}

type cleanupTransport struct {
	budget *budgetTransport
	used   bool
}

func (c *cleanupTransport) release() {
	c.budget.mu.Lock()
	defer c.budget.mu.Unlock()
	if !c.used {
		c.used = true
		c.budget.reserved--
	}
}
func (c *cleanupTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	b := c.budget
	b.mu.Lock()
	if c.used {
		b.mu.Unlock()
		return nil, ErrRequestBudget
	}
	c.used = true
	b.reserved--
	b.count.Add(1)
	b.mu.Unlock()
	return b.base.RoundTrip(r)
}

// ReserveCleanup ensures create/use/delete fit before a cache can be created.
// The reserved request can run after cancellation, but remains inside the same
// total HTTP budget. The caller must release the permit if creation fails.
func (b *budgetTransport) ReserveCleanup() (http.RoundTripper, func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit-b.count.Load()-b.reserved < 3 {
		return nil, nil, ErrRequestBudget
	}
	b.reserved++
	cleanup := &cleanupTransport{budget: b}
	return cleanup, cleanup.release, nil
}

func (b *budgetTransport) Available() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit - b.count.Load() - b.reserved
}

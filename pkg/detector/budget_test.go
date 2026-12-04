package detector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type budgetFakeTransport func(*http.Request) (*http.Response, error)

func (f budgetFakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestCleanupReservationSurvivesCancellationAndBudgetExhaustion(t *testing.T) {
	var calls atomic.Int64
	b := &budgetTransport{limit: 3, base: budgetFakeTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	cleanup, release, err := b.ReserveCleanup()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	for range 2 {
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://example.test", nil)
		resp, err := b.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	req, _ := http.NewRequest("POST", "https://example.test", nil)
	if _, err := b.RoundTrip(req); err != ErrRequestBudget {
		t.Fatal("reserved request spent")
	}
	cancel()
	req, _ = http.NewRequestWithContext(context.WithoutCancel(ctx), "DELETE", "https://example.test", nil)
	resp, err := cleanup.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, err := cleanup.RoundTrip(req); err != ErrRequestBudget {
		t.Fatal("cleanup repeated outside budget")
	}
	release()
	if calls.Load() != 3 || b.count.Load() != 3 || b.reserved != 0 {
		t.Fatal("invalid accounting", calls.Load(), b.count.Load(), b.reserved)
	}
}
func TestCleanupBudgetConcurrentRequests(t *testing.T) {
	b := &budgetTransport{limit: 10, base: budgetFakeTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	cleanup, release, err := b.ReserveCleanup()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var group sync.WaitGroup
	for range 30 {
		group.Add(1)
		go func() {
			defer group.Done()
			req, _ := http.NewRequest("POST", "https://example.test", nil)
			resp, err := b.RoundTrip(req)
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	group.Wait()
	if b.count.Load() != 9 {
		t.Fatal("cleanup not reserved", b.count.Load())
	}
	req, _ := http.NewRequest("DELETE", "https://example.test", nil)
	resp, err := cleanup.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if b.count.Load() != 10 {
		t.Fatal("cleanup not counted")
	}
}
func TestCannotCreateCacheWithoutWholeLifecycleBudget(t *testing.T) {
	b := &budgetTransport{limit: 2}
	if _, _, err := b.ReserveCleanup(); err != ErrRequestBudget {
		t.Fatal("insufficient lifecycle budget accepted")
	}
}

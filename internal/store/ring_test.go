package store

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
)

func TestRingStoreOverwriteAndMonotonicIDs(t *testing.T) {
	s := NewRingStore(3)

	for i := 1; i <= 5; i++ {
		e := s.Add(Entry{
			Method:     "GET",
			Path:       fmt.Sprintf("/items/%d", i),
			StatusCode: 200,
		})
		if e.ID != uint64(i) {
			t.Fatalf("expected ID %d, got %d", i, e.ID)
		}
	}

	if s.Len() != 3 {
		t.Fatalf("expected len 3, got %d", s.Len())
	}

	if _, ok := s.Get(1); ok {
		t.Fatalf("expected ID 1 to be evicted")
	}
	if _, ok := s.Get(2); ok {
		t.Fatalf("expected ID 2 to be evicted")
	}

	got, ok := s.Get(4)
	if !ok || got.Path != "/items/4" {
		t.Fatalf("expected ID 4 with /items/4, got %+v (ok=%v)", got, ok)
	}

	list := s.List(Filter{})
	if len(list) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(list))
	}
	if list[0].ID != 5 || list[1].ID != 4 || list[2].ID != 3 {
		t.Fatalf("expected newest-first [5,4,3], got [%d,%d,%d]", list[0].ID, list[1].ID, list[2].ID)
	}
}

func TestRingStoreFiltersAndClear(t *testing.T) {
	s := NewRingStore(10)

	s.Add(Entry{Method: "GET", Path: "/api/users", StatusCode: 200})
	s.Add(Entry{Method: "POST", Path: "/api/users", StatusCode: 201})
	s.Add(Entry{Method: "GET", Path: "/api/orders", StatusCode: 404})
	s.Add(Entry{Method: "DELETE", Path: "/api/orders/1", StatusCode: 502})
	s.Add(Entry{Method: "GET", Path: "/health", StatusCode: 204})

	byMethod := s.List(Filter{Method: "get"})
	if len(byMethod) != 3 {
		t.Fatalf("expected 3 GET entries, got %d", len(byMethod))
	}

	byClass := s.List(Filter{Status: "2xx"})
	if len(byClass) != 3 {
		t.Fatalf("expected 3 2xx entries, got %d", len(byClass))
	}

	byExact := s.List(Filter{Status: "404"})
	if len(byExact) != 1 || byExact[0].Path != "/api/orders" {
		t.Fatalf("unexpected 404 filter result: %+v", byExact)
	}

	byPrefix := s.List(Filter{PathPrefix: "/api/users", Limit: 1})
	if len(byPrefix) != 1 || byPrefix[0].Method != "POST" {
		t.Fatalf("expected latest /api/users entry (POST), got %+v", byPrefix)
	}

	cleared := s.Clear()
	if cleared != 5 {
		t.Fatalf("expected 5 cleared, got %d", cleared)
	}
	if s.Len() != 0 {
		t.Fatalf("expected len 0 after clear, got %d", s.Len())
	}

	next := s.Add(Entry{Method: "GET", Path: "/after", StatusCode: 200})
	if next.ID != 6 {
		t.Fatalf("expected monotonic ID 6 after clear, got %d", next.ID)
	}
}

func TestRingStoreCloningAndConcurrency(t *testing.T) {
	s := NewRingStore(50)

	hdr := http.Header{"X-Test": {"orig"}}
	body := []byte("hello")
	stored := s.Add(Entry{
		Method:         "POST",
		Path:           "/echo",
		StatusCode:     200,
		RequestHeaders: hdr,
		RequestBody:    body,
	})

	// Mutate caller inputs and returned copy; stored state must stay intact.
	hdr.Set("X-Test", "mutated")
	body[0] = 'X'
	stored.RequestHeaders.Set("X-Test", "mutated-copy")

	got, ok := s.Get(stored.ID)
	if !ok {
		t.Fatalf("expected entry %d", stored.ID)
	}
	if got.RequestHeaders.Get("X-Test") != "orig" {
		t.Fatalf("stored header was mutated: %q", got.RequestHeaders.Get("X-Test"))
	}
	if string(got.RequestBody) != "hello" {
		t.Fatalf("stored body was mutated: %q", string(got.RequestBody))
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				e := s.Add(Entry{
					Method:     "GET",
					Path:       fmt.Sprintf("/w/%d/%d", worker, i),
					StatusCode: 200,
				})
				_, _ = s.Get(e.ID)
				_ = s.List(Filter{Limit: 5})
			}
		}(g)
	}
	wg.Wait()
}

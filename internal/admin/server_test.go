package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gusmcoelho/reqtap/internal/store"
)

func TestAdminListGetCurlAndClear(t *testing.T) {
	target, _ := url.Parse("https://api.example.com/v1")
	st := store.NewRingStore(10)

	st.Add(store.Entry{
		Method:     "POST",
		Path:       "/users",
		RawQuery:   "tag=a'b",
		StatusCode: 201,
		DurationMs: 12,
		RequestHeaders: http.Header{
			"Content-Type":  {"application/json"},
			"Authorization": {"[REDACTED]"},
			"Host":          {"localhost:8080"},
		},
		RequestBody: []byte(`{"name":"O'Reilly"}`),
	})

	srv := NewServer(st, target, 5*time.Second)

	// List with filter
	req := httptest.NewRequest(http.MethodGet, "/requests?method=POST&status=2xx", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var listResp struct {
		Count   int           `json:"count"`
		Entries []store.Entry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if listResp.Count != 1 || listResp.Entries[0].ID != 1 {
		t.Fatalf("unexpected list response: %+v", listResp)
	}

	// Get single
	req = httptest.NewRequest(http.MethodGet, "/requests/1", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on get, got %d", rec.Code)
	}

	// Curl escaping check
	req = httptest.NewRequest(http.MethodGet, "/requests/1/curl", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on curl, got %d", rec.Code)
	}
	curlOut := rec.Body.String()
	if !strings.Contains(curlOut, `'{"name":"O'\''Reilly"}'`) {
		t.Fatalf("expected POSIX single-quote escaping in body, got: %s", curlOut)
	}
	if !strings.Contains(curlOut, `'https://api.example.com/v1/users?tag=a'\''b'`) {
		t.Fatalf("expected POSIX single-quote escaping in URL, got: %s", curlOut)
	}
	if strings.Contains(curlOut, "Host:") {
		t.Fatalf("did not expect Host header in curl output: %s", curlOut)
	}

	// Clear
	req = httptest.NewRequest(http.MethodDelete, "/requests", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d", rec.Code)
	}
	if st.Len() != 0 {
		t.Fatalf("expected store empty after delete")
	}
}

func TestAdminReplayComparesStatusAndSHA256(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"ping":1}` {
			t.Fatalf("unexpected replay body: %q", string(body))
		}
		if n == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":false}`))
	}))
	defer upstream.Close()

	target, _ := url.Parse(upstream.URL)
	st := store.NewRingStore(10)

	origBody := []byte(`{"ok":true}`)
	origSum := sha256.Sum256(origBody)
	st.Add(store.Entry{
		Method:         http.MethodPost,
		Path:           "/ping",
		StatusCode:     http.StatusOK,
		DurationMs:     5,
		RequestHeaders: http.Header{"Content-Type": {"application/json"}},
		RequestBody:    []byte(`{"ping":1}`),
		ResponseSHA256: hex.EncodeToString(origSum[:]),
	})

	srv := NewServer(st, target, 5*time.Second)

	// First replay matches original status + SHA-256
	req := httptest.NewRequest(http.MethodPost, "/requests/1/replay", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var res1 ReplayResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res1); err != nil {
		t.Fatalf("decode replay 1: %v", err)
	}
	if !res1.StatusMatch || !res1.SHA256Match || res1.ReplayStatus != http.StatusOK {
		t.Fatalf("expected matching replay, got %+v", res1)
	}

	// Second replay diverges in status and SHA-256
	req = httptest.NewRequest(http.MethodPost, "/requests/1/replay", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var res2 ReplayResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res2); err != nil {
		t.Fatalf("decode replay 2: %v", err)
	}
	if res2.StatusMatch || res2.SHA256Match || res2.ReplayStatus != http.StatusAccepted {
		t.Fatalf("expected diverging replay, got %+v", res2)
	}
}

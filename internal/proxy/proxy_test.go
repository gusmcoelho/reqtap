package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gusmcoelho/reqtap/internal/store"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	ch  chan struct{}
}

func newSyncLogBuffer() *syncLogBuffer {
	return &syncLogBuffer{ch: make(chan struct{}, 16)}
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	select {
	case b.ch <- struct{}{}:
	default:
	}
	return n, err
}

func (b *syncLogBuffer) WaitString(t *testing.T) string {
	t.Helper()
	select {
	case <-b.ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for log line")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestProxyForwardsLiveAuthAndRedactsStoredCopy(t *testing.T) {
	var upstreamAuth, upstreamCustom string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth = r.Header.Get("Authorization")
		upstreamCustom = r.Header.Get("X-Secret-Token")
		w.Header().Set("Set-Cookie", "session=live-cookie")
		w.Header().Set("X-Public", "ok")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"created":true}`))
	}))
	defer upstream.Close()

	target, _ := url.Parse(upstream.URL)
	st := store.NewRingStore(10)
	logBuf := newSyncLogBuffer()

	h := NewHandler(Config{
		Target:        target,
		MaxBody:       1024,
		Timeout:       5 * time.Second,
		RedactHeaders: []string{"x-secret-token"},
		LogOut:        logBuf,
	}, st)

	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/orders?dry=1", strings.NewReader(`{"item":"book"}`))
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("X-Secret-Token", "abc-123")
	req.Header.Set("X-Trace", "trace-99")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	if string(body) != `{"created":true}` {
		t.Fatalf("unexpected response body: %q", string(body))
	}

	// Live traffic must NOT be redacted.
	if upstreamAuth != "Bearer top-secret" {
		t.Fatalf("live Authorization header was altered: %q", upstreamAuth)
	}
	if upstreamCustom != "abc-123" {
		t.Fatalf("live X-Secret-Token header was altered: %q", upstreamCustom)
	}
	if resp.Header.Get("Set-Cookie") != "session=live-cookie" {
		t.Fatalf("live Set-Cookie header was altered: %q", resp.Header.Get("Set-Cookie"))
	}

	_ = logBuf.WaitString(t)

	// Stored copy MUST be redacted.
	entry, ok := st.Get(1)
	if !ok {
		t.Fatalf("expected entry 1 in store")
	}
	if entry.RequestHeaders.Get("Authorization") != "[REDACTED]" {
		t.Fatalf("expected stored Authorization redacted, got %q", entry.RequestHeaders.Get("Authorization"))
	}
	if entry.RequestHeaders.Get("X-Secret-Token") != "[REDACTED]" {
		t.Fatalf("expected stored X-Secret-Token redacted, got %q", entry.RequestHeaders.Get("X-Secret-Token"))
	}
	if entry.RequestHeaders.Get("X-Trace") != "trace-99" {
		t.Fatalf("expected X-Trace preserved, got %q", entry.RequestHeaders.Get("X-Trace"))
	}
	if entry.ResponseHeaders.Get("Set-Cookie") != "[REDACTED]" {
		t.Fatalf("expected stored Set-Cookie redacted, got %q", entry.ResponseHeaders.Get("Set-Cookie"))
	}
	if entry.RawQuery != "dry=1" {
		t.Fatalf("expected RawQuery dry=1, got %q", entry.RawQuery)
	}
}

func TestProxyBodyTeeingDoesNotTruncateLiveTraffic(t *testing.T) {
	largeReq := strings.Repeat("A", 500)
	largeResp := strings.Repeat("B", 700)

	var gotUpstreamReq string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotUpstreamReq = string(b)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(largeResp))
	}))
	defer upstream.Close()

	target, _ := url.Parse(upstream.URL)
	st := store.NewRingStore(10)
	logBuf := newSyncLogBuffer()

	h := NewHandler(Config{
		Target:  target,
		MaxBody: 64, // Smaller than both request and response.
		Timeout: 5 * time.Second,
		Raw:     true,
		JSONLog: true,
		LogOut:  logBuf,
	}, st)

	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	resp, err := http.Post(proxySrv.URL+"/big", "text/plain", strings.NewReader(largeReq))
	if err != nil {
		t.Fatalf("proxy POST failed: %v", err)
	}
	defer resp.Body.Close()

	gotClientResp, _ := io.ReadAll(resp.Body)
	if gotUpstreamReq != largeReq {
		t.Fatalf("upstream received truncated request: len=%d want=%d", len(gotUpstreamReq), len(largeReq))
	}
	if string(gotClientResp) != largeResp {
		t.Fatalf("client received truncated response: len=%d want=%d", len(gotClientResp), len(largeResp))
	}

	line := logBuf.WaitString(t)

	entry, ok := st.Get(1)
	if !ok {
		t.Fatalf("expected entry 1")
	}
	if !entry.RequestTruncated || len(entry.RequestBody) != 64 || entry.RequestSize != 500 {
		t.Fatalf("unexpected request capture stats: truncated=%v len=%d size=%d",
			entry.RequestTruncated, len(entry.RequestBody), entry.RequestSize)
	}
	if !entry.ResponseTruncated || len(entry.ResponseBody) != 64 || entry.ResponseSize != 700 {
		t.Fatalf("unexpected response capture stats: truncated=%v len=%d size=%d",
			entry.ResponseTruncated, len(entry.ResponseBody), entry.ResponseSize)
	}

	wantReqSum := sha256.Sum256([]byte(largeReq))
	if entry.RequestSHA256 != hex.EncodeToString(wantReqSum[:]) {
		t.Fatalf("request sha256 mismatch: got %s", entry.RequestSHA256)
	}
	wantRespSum := sha256.Sum256([]byte(largeResp))
	if entry.ResponseSHA256 != hex.EncodeToString(wantRespSum[:]) {
		t.Fatalf("response sha256 mismatch: got %s", entry.ResponseSHA256)
	}

	var rec map[string]any
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatalf("expected valid NDJSON log line, got %q: %v", line, err)
	}
	if rec["method"] != "POST" || rec["path"] != "/big" {
		t.Fatalf("unexpected NDJSON log fields: %+v", rec)
	}
}

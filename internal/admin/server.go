package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gusmcoelho/reqtap/internal/proxy"
	"github.com/gusmcoelho/reqtap/internal/store"
)

// Server exposes the JSON inspection, curl export, and replay API.
type Server struct {
	store  *store.RingStore
	target *url.URL
	client *http.Client
	mux    *http.ServeMux
}

// NewServer constructs an admin API server backed by s and targeting target for replays.
func NewServer(s *store.RingStore, target *url.URL, timeout time.Duration) *Server {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	srv := &Server{
		store:  s,
		target: target,
		client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		mux: http.NewServeMux(),
	}
	srv.routes()
	return srv
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /requests", s.handleList)
	s.mux.HandleFunc("GET /requests/{id}", s.handleGet)
	s.mux.HandleFunc("GET /requests/{id}/curl", s.handleCurl)
	s.mux.HandleFunc("POST /requests/{id}/replay", s.handleReplay)
	s.mux.HandleFunc("DELETE /requests", s.handleClear)
}

// ServeHTTP dispatches admin API requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var limit int
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid limit parameter")
			return
		}
		limit = n
	}

	entries := s.store.List(store.Filter{
		Method:     q.Get("method"),
		Status:     q.Get("status"),
		PathPrefix: q.Get("path"),
		Limit:      limit,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"count":   len(entries),
		"entries": entries,
	})
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	entry, found := s.store.Get(id)
	if !found {
		writeError(w, http.StatusNotFound, "request not found")
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (s *Server) handleCurl(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	entry, found := s.store.Get(id)
	if !found {
		writeError(w, http.StatusNotFound, "request not found")
		return
	}
	cmd := FormatCurl(s.target, entry)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, cmd+"\n")
}

// ReplayResult summarizes the comparison between the original exchange and its replay.
type ReplayResult struct {
	OriginalID             uint64      `json:"original_id"`
	OriginalStatus         int         `json:"original_status"`
	ReplayStatus           int         `json:"replay_status"`
	StatusMatch            bool        `json:"status_match"`
	OriginalDurationMs     int64       `json:"original_duration_ms"`
	ReplayDurationMs       int64       `json:"replay_duration_ms"`
	OriginalResponseSHA256 string      `json:"original_response_sha256"`
	ReplayResponseSHA256   string      `json:"replay_response_sha256"`
	SHA256Match            bool        `json:"sha256_match"`
	ReplayResponseSize     int64       `json:"replay_response_size"`
	ReplayHeaders          http.Header `json:"replay_headers"`
	ReplayBody             string      `json:"replay_body,omitempty"`
	ReplayBodyBase64       string      `json:"replay_body_base64,omitempty"`
	Warning                string      `json:"warning,omitempty"`
}

func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	entry, found := s.store.Get(id)
	if !found {
		writeError(w, http.StatusNotFound, "request not found")
		return
	}

	targetURL := proxy.JoinTargetURL(s.target, &url.URL{
		Path:     entry.Path,
		RawQuery: entry.RawQuery,
	})

	var bodyReader io.Reader
	if len(entry.RequestBody) > 0 {
		bodyReader = bytes.NewReader(entry.RequestBody)
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.client.Timeout)
	defer cancel()

	outReq, err := http.NewRequestWithContext(ctx, entry.Method, targetURL.String(), bodyReader)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("build replay request: %v", err))
		return
	}

	for k, vals := range entry.RequestHeaders {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if ck == "Host" || ck == "Content-Length" || ck == "Transfer-Encoding" {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}

	start := time.Now()
	resp, err := s.client.Do(outReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("replay failed: %v", err))
		return
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("read replay body: %v", err))
		return
	}
	elapsed := time.Since(start)

	sum := sha256.Sum256(respBytes)
	replaySHA := hex.EncodeToString(sum[:])
	bodyText, bodyB64 := store.EncodeBody(respBytes)

	res := ReplayResult{
		OriginalID:             entry.ID,
		OriginalStatus:         entry.StatusCode,
		ReplayStatus:           resp.StatusCode,
		StatusMatch:            entry.StatusCode == resp.StatusCode,
		OriginalDurationMs:     entry.DurationMs,
		ReplayDurationMs:       elapsed.Milliseconds(),
		OriginalResponseSHA256: entry.ResponseSHA256,
		ReplayResponseSHA256:   replaySHA,
		SHA256Match:            entry.ResponseSHA256 == replaySHA,
		ReplayResponseSize:     int64(len(respBytes)),
		ReplayHeaders:          resp.Header.Clone(),
		ReplayBody:             bodyText,
		ReplayBodyBase64:       bodyB64,
	}
	if entry.RequestTruncated {
		res.Warning = "original request body was truncated at max-body"
	}

	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleClear(w http.ResponseWriter, _ *http.Request) {
	removed := s.store.Clear()
	writeJSON(w, http.StatusOK, map[string]int{"cleared": removed})
}

// FormatCurl renders a POSIX-safe curl command for replaying the captured entry.
func FormatCurl(target *url.URL, entry store.Entry) string {
	fullURL := proxy.JoinTargetURL(target, &url.URL{
		Path:     entry.Path,
		RawQuery: entry.RawQuery,
	})

	parts := []string{
		"curl",
		"-X", shellQuote(entry.Method),
	}

	keys := make([]string, 0, len(entry.RequestHeaders))
	for k := range entry.RequestHeaders {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if ck == "Host" || ck == "Content-Length" || ck == "Transfer-Encoding" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		for _, v := range entry.RequestHeaders[k] {
			parts = append(parts, "-H", shellQuote(fmt.Sprintf("%s: %s", k, v)))
		}
	}

	if len(entry.RequestBody) > 0 {
		parts = append(parts, "--data-binary", shellQuote(string(entry.RequestBody)))
	}

	parts = append(parts, shellQuote(fullURL.String()))
	return strings.Join(parts, " ")
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func parseID(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	raw := r.PathValue("id")
	id, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || id == 0 {
		writeError(w, http.StatusBadRequest, "invalid request id")
		return 0, false
	}
	return id, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

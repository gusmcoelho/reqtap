package store

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Entry holds the captured metadata and bounded payload for a single proxied HTTP exchange.
type Entry struct {
	ID                 uint64      `json:"id"`
	Timestamp          time.Time   `json:"timestamp"`
	Method             string      `json:"method"`
	Path               string      `json:"path"`
	RawQuery           string      `json:"raw_query,omitempty"`
	StatusCode         int         `json:"status_code"`
	DurationMs         int64       `json:"duration_ms"`
	RequestHeaders     http.Header `json:"request_headers"`
	RequestBody        []byte      `json:"-"`
	RequestBodyText    string      `json:"request_body,omitempty"`
	RequestBodyBase64  string      `json:"request_body_base64,omitempty"`
	RequestSize        int64       `json:"request_size"`
	RequestTruncated   bool        `json:"request_truncated,omitempty"`
	RequestSHA256      string      `json:"request_sha256"`
	ResponseHeaders    http.Header `json:"response_headers"`
	ResponseBody       []byte      `json:"-"`
	ResponseBodyText   string      `json:"response_body,omitempty"`
	ResponseBodyBase64 string      `json:"response_body_base64,omitempty"`
	ResponseSize       int64       `json:"response_size"`
	ResponseTruncated  bool        `json:"response_truncated,omitempty"`
	ResponseSHA256     string      `json:"response_sha256"`
	Error              string      `json:"error,omitempty"`
}

// EncodeBody splits raw captured bytes into either a UTF-8 string or base64 representation.
func EncodeBody(b []byte) (text string, b64 string) {
	if len(b) == 0 {
		return "", ""
	}
	if utf8.Valid(b) {
		return string(b), ""
	}
	return "", base64.StdEncoding.EncodeToString(b)
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

func cloneEntry(e Entry) Entry {
	e.RequestHeaders = e.RequestHeaders.Clone()
	e.ResponseHeaders = e.ResponseHeaders.Clone()
	e.RequestBody = cloneBytes(e.RequestBody)
	e.ResponseBody = cloneBytes(e.ResponseBody)
	return e
}

// Filter restricts which entries are returned by List.
type Filter struct {
	Method     string
	Status     string
	PathPrefix string
	Limit      int
}

// RingStore is a thread-safe fixed-capacity ring buffer of HTTP entries.
type RingStore struct {
	mu       sync.RWMutex
	entries  []Entry
	capacity int
	head     int
	count    int
	nextID   uint64
}

// NewRingStore creates a RingStore with the given maximum entry capacity.
func NewRingStore(capacity int) *RingStore {
	if capacity < 1 {
		capacity = 1
	}
	return &RingStore{
		entries:  make([]Entry, capacity),
		capacity: capacity,
		nextID:   1,
	}
}

// Add assigns a monotonic ID and stores a copy of the entry, overwriting the oldest if full.
func (s *RingStore) Add(entry Entry) Entry {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry = cloneEntry(entry)
	entry.ID = s.nextID
	s.nextID++
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	if len(entry.RequestBody) > 0 && entry.RequestBodyText == "" && entry.RequestBodyBase64 == "" {
		entry.RequestBodyText, entry.RequestBodyBase64 = EncodeBody(entry.RequestBody)
	}
	if len(entry.ResponseBody) > 0 && entry.ResponseBodyText == "" && entry.ResponseBodyBase64 == "" {
		entry.ResponseBodyText, entry.ResponseBodyBase64 = EncodeBody(entry.ResponseBody)
	}

	idx := (s.head + s.count) % s.capacity
	if s.count < s.capacity {
		s.entries[idx] = entry
		s.count++
	} else {
		s.entries[s.head] = entry
		s.head = (s.head + 1) % s.capacity
	}

	return cloneEntry(entry)
}

// Get returns the entry with the given ID if it is still in the buffer.
func (s *RingStore) Get(id uint64) (Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for i := 0; i < s.count; i++ {
		idx := (s.head + i) % s.capacity
		if s.entries[idx].ID == id {
			return cloneEntry(s.entries[idx]), true
		}
	}
	return Entry{}, false
}

// List returns matching entries ordered from newest to oldest.
func (s *RingStore) List(f Filter) []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Entry, 0, s.count)
	for i := s.count - 1; i >= 0; i-- {
		idx := (s.head + i) % s.capacity
		e := s.entries[idx]
		if !matchesFilter(e, f) {
			continue
		}
		out = append(out, cloneEntry(e))
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out
}

// Clear removes all stored entries while preserving the monotonic ID sequence.
func (s *RingStore) Clear() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	removed := s.count
	for i := 0; i < s.count; i++ {
		idx := (s.head + i) % s.capacity
		s.entries[idx] = Entry{}
	}
	s.head = 0
	s.count = 0
	return removed
}

// Len returns the number of entries currently stored.
func (s *RingStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

func matchesFilter(e Entry, f Filter) bool {
	if f.Method != "" && !strings.EqualFold(e.Method, f.Method) {
		return false
	}
	if f.PathPrefix != "" && !strings.HasPrefix(e.Path, f.PathPrefix) {
		return false
	}
	if f.Status != "" && !matchesStatus(e.StatusCode, f.Status) {
		return false
	}
	return true
}

func matchesStatus(code int, pattern string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if len(p) == 3 && strings.HasSuffix(p, "xx") && p[0] >= '1' && p[0] <= '5' {
		class := int(p[0] - '0')
		return code/100 == class
	}
	want, err := strconv.Atoi(p)
	if err != nil {
		return false
	}
	return code == want
}

package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gusmcoelho/reqtap/internal/store"
)

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

var defaultRedactHeaders = []string{
	"Authorization",
	"Cookie",
	"Set-Cookie",
	"X-Api-Key",
}

// Config controls reverse proxy behavior, capture limits, redaction, and logging.
type Config struct {
	Target        *url.URL
	MaxBody       int64
	Timeout       time.Duration
	RedactHeaders []string
	Raw           bool
	JSONLog       bool
	LogOut        io.Writer
}

// Handler is an HTTP reverse proxy that records traffic into a RingStore.
type Handler struct {
	cfg       Config
	store     *store.RingStore
	transport *http.Transport
	redactSet map[string]struct{}
	logMu     sync.Mutex
	logOut    io.Writer
}

// NewHandler constructs a proxy Handler targeting cfg.Target and recording into s.
func NewHandler(cfg Config, s *store.RingStore) *Handler {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.MaxBody < 0 {
		cfg.MaxBody = 0
	}
	out := cfg.LogOut
	if out == nil {
		out = os.Stdout
	}

	redact := make(map[string]struct{})
	for _, h := range defaultRedactHeaders {
		redact[textproto.CanonicalMIMEHeaderKey(h)] = struct{}{}
	}
	for _, h := range cfg.RedactHeaders {
		trimmed := strings.TrimSpace(h)
		if trimmed != "" {
			redact[textproto.CanonicalMIMEHeaderKey(trimmed)] = struct{}{}
		}
	}

	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   cfg.Timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
	}

	return &Handler{
		cfg:       cfg,
		store:     s,
		transport: tr,
		redactSet: redact,
		logOut:    out,
	}
}

// ServeHTTP forwards the incoming request to the target, streams the response, and records the exchange.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	ctx := r.Context()
	var cancel context.CancelFunc
	if h.cfg.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, h.cfg.Timeout)
		defer cancel()
	}

	// Clone original headers before hop-by-hop stripping so stored headers reflect what arrived,
	// while outgoing request gets hop-by-hop headers removed.
	capturedReqHeaders := r.Header.Clone()

	outURL := JoinTargetURL(h.cfg.Target, r.URL)
	outReq := r.Clone(ctx)
	outReq.URL = outURL
	outReq.RequestURI = ""
	outReq.Host = h.cfg.Target.Host

	stripHopByHop(outReq.Header)
	if clientIP, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && clientIP != "" {
		if prior := outReq.Header.Get("X-Forwarded-For"); prior != "" {
			outReq.Header.Set("X-Forwarded-For", prior+", "+clientIP)
		} else {
			outReq.Header.Set("X-Forwarded-For", clientIP)
		}
	}

	reqTap := newBodyTap(r.Body, h.cfg.MaxBody)
	if r.Body != nil && r.Body != http.NoBody {
		outReq.Body = reqTap
	}

	resp, err := h.transport.RoundTrip(outReq)
	if err != nil {
		duration := time.Since(start)
		entry := store.Entry{
			Timestamp:      start.UTC(),
			Method:         r.Method,
			Path:           r.URL.Path,
			RawQuery:       r.URL.RawQuery,
			StatusCode:     http.StatusBadGateway,
			DurationMs:     duration.Milliseconds(),
			RequestHeaders: h.maybeRedact(capturedReqHeaders),
			RequestBody:    reqTap.Bytes(),
			RequestSize:    reqTap.Total(),
			RequestTruncated: reqTap.Truncated(),
			RequestSHA256:  reqTap.SumHex(),
			ResponseSHA256: emptySHA256(),
			Error:          err.Error(),
		}
		stored := h.store.Add(entry)
		h.writeLog(stored)
		http.Error(w, fmt.Sprintf("upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Capture response headers before hop-by-hop stripping, then forward live headers cleanly.
	capturedRespHeaders := resp.Header.Clone()
	liveRespHeaders := resp.Header.Clone()
	stripHopByHop(liveRespHeaders)
	for k, vals := range liveRespHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	respTap := newBodyTap(resp.Body, h.cfg.MaxBody)
	_, copyErr := io.Copy(w, respTap)

	duration := time.Since(start)
	entry := store.Entry{
		Timestamp:         start.UTC(),
		Method:            r.Method,
		Path:              r.URL.Path,
		RawQuery:          r.URL.RawQuery,
		StatusCode:        resp.StatusCode,
		DurationMs:        duration.Milliseconds(),
		RequestHeaders:    h.maybeRedact(capturedReqHeaders),
		RequestBody:       reqTap.Bytes(),
		RequestSize:       reqTap.Total(),
		RequestTruncated:  reqTap.Truncated(),
		RequestSHA256:     reqTap.SumHex(),
		ResponseHeaders:   h.maybeRedact(capturedRespHeaders),
		ResponseBody:      respTap.Bytes(),
		ResponseSize:      respTap.Total(),
		ResponseTruncated: respTap.Truncated(),
		ResponseSHA256:    respTap.SumHex(),
	}
	if copyErr != nil {
		entry.Error = copyErr.Error()
	}

	stored := h.store.Add(entry)
	h.writeLog(stored)
}

func (h *Handler) maybeRedact(hdr http.Header) http.Header {
	if hdr == nil {
		return nil
	}
	out := hdr.Clone()
	if h.cfg.Raw {
		return out
	}
	for k := range out {
		if _, ok := h.redactSet[textproto.CanonicalMIMEHeaderKey(k)]; ok {
			out[k] = []string{"[REDACTED]"}
		}
	}
	return out
}

type logRecord struct {
	ID           uint64 `json:"id"`
	Timestamp    string `json:"timestamp"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	StatusCode   int    `json:"status_code"`
	DurationMs   int64  `json:"duration_ms"`
	RequestSize  int64  `json:"request_size"`
	ResponseSize int64  `json:"response_size"`
	Error        string `json:"error,omitempty"`
}

func (h *Handler) writeLog(e store.Entry) {
	h.logMu.Lock()
	defer h.logMu.Unlock()

	if h.cfg.JSONLog {
		rec := logRecord{
			ID:           e.ID,
			Timestamp:    e.Timestamp.Format(time.RFC3339Nano),
			Method:       e.Method,
			Path:         e.Path,
			StatusCode:   e.StatusCode,
			DurationMs:   e.DurationMs,
			RequestSize:  e.RequestSize,
			ResponseSize: e.ResponseSize,
			Error:        e.Error,
		}
		_ = json.NewEncoder(h.logOut).Encode(rec)
		return
	}

	path := e.Path
	if e.RawQuery != "" {
		path += "?" + e.RawQuery
	}
	if e.Error != "" {
		fmt.Fprintf(h.logOut, "#%d %d %s %s %dms req=%dB resp=%dB err=%s\n",
			e.ID, e.StatusCode, e.Method, path, e.DurationMs, e.RequestSize, e.ResponseSize, e.Error)
		return
	}
	fmt.Fprintf(h.logOut, "#%d %d %s %s %dms req=%dB resp=%dB\n",
		e.ID, e.StatusCode, e.Method, path, e.DurationMs, e.RequestSize, e.ResponseSize)
}

// JoinTargetURL combines the configured upstream base URL with an incoming request URL.
func JoinTargetURL(target, reqURL *url.URL) *url.URL {
	out := *target
	out.Path = singleJoiningSlash(target.Path, reqURL.Path)
	out.RawPath = ""
	if target.RawQuery == "" || reqURL.RawQuery == "" {
		out.RawQuery = target.RawQuery + reqURL.RawQuery
	} else {
		out.RawQuery = target.RawQuery + "&" + reqURL.RawQuery
	}
	return &out
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		if b == "" {
			return a
		}
		return a + "/" + b
	default:
		return a + b
	}
}

func stripHopByHop(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

type bodyTap struct {
	rc        io.ReadCloser
	maxBytes  int64
	buf       bytes.Buffer
	hasher    hash.Hash
	total     int64
	truncated bool
}

func newBodyTap(rc io.ReadCloser, maxBytes int64) *bodyTap {
	return &bodyTap{
		rc:       rc,
		maxBytes: maxBytes,
		hasher:   sha256.New(),
	}
}

func (t *bodyTap) Read(p []byte) (int, error) {
	if t.rc == nil {
		return 0, io.EOF
	}
	n, err := t.rc.Read(p)
	if n > 0 {
		chunk := p[:n]
		_, _ = t.hasher.Write(chunk)
		t.total += int64(n)

		remaining := t.maxBytes - int64(t.buf.Len())
		if remaining > 0 {
			if int64(n) <= remaining {
				t.buf.Write(chunk)
			} else {
				t.buf.Write(chunk[:remaining])
				t.truncated = true
			}
		} else {
			t.truncated = true
		}
	}
	return n, err
}

func (t *bodyTap) Close() error {
	if t.rc == nil {
		return nil
	}
	return t.rc.Close()
}

func (t *bodyTap) Bytes() []byte {
	if t.buf.Len() == 0 {
		return nil
	}
	cp := make([]byte, t.buf.Len())
	copy(cp, t.buf.Bytes())
	return cp
}

func (t *bodyTap) Total() int64 {
	return t.total
}

func (t *bodyTap) Truncated() bool {
	return t.truncated
}

func (t *bodyTap) SumHex() string {
	return hex.EncodeToString(t.hasher.Sum(nil))
}

func emptySHA256() string {
	sum := sha256.Sum256(nil)
	return hex.EncodeToString(sum[:])
}

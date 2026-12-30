package web

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// maxFeedRequests is the maximum number of entries to keep in a feedLog.
	maxFeedRequests = 500

	// maxClientName is the maximum length of a client's name.
	maxClientName = 100
)

// startTime is when Deceptifeed started.
var startTime = time.Now()

// feedRequest describes the requests from an IP for the same feed, with the same
// result.
type feedRequest struct {
	IP     netip.Addr
	Feed   string
	Result string
	Client string // The latest User-Agent header. It can be anything.
	Count  int
	Last   time.Time
}

// IsAllowed returns whether the feed was sent.
func (f feedRequest) IsAllowed() bool { return f.Result == "OK" }

// feedLog records who requests the threatfeed and Atom reports. It's only kept in
// memory.
type feedLog struct {
	mu       sync.Mutex
	requests []feedRequest // Sorted by Last, oldest first.
}

// add records a request. The oldest entry is removed if it's full.
func (l *feedLog) add(request feedRequest) {
	l.mu.Lock()
	defer l.mu.Unlock()

	request.Count = 1
	request.Last = time.Now()

	i := slices.IndexFunc(l.requests, func(f feedRequest) bool {
		return f.IP == request.IP && f.Feed == request.Feed && f.Result == request.Result
	})
	if i != -1 {
		request.Count += l.requests[i].Count
		l.requests = slices.Delete(l.requests, i, i+1)
	} else if len(l.requests) >= maxFeedRequests {
		l.requests = slices.Delete(l.requests, 0, 1)
	}
	l.requests = append(l.requests, request)
}

// list returns the entries, newest first.
func (l *feedLog) list() []feedRequest {
	l.mu.Lock()
	defer l.mu.Unlock()

	requests := slices.Clone(l.requests)
	slices.Reverse(requests)
	return requests
}

// statusWriter is an http.ResponseWriter that records the response's status.
type statusWriter struct {
	http.ResponseWriter
	status int
}

// WriteHeader records the status before sending it.
func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// logRequest records each request and its result in the feed log.
func (s *webServer) logRequest(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)

		client, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			return
		}

		// TAXII clients request several addresses, so they're combined.
		feed := r.URL.Path
		if strings.HasPrefix(feed, "/taxii2/") {
			feed = "/taxii2/"
		}
		name := r.UserAgent()
		name = strings.ToValidUTF8(name[:min(len(name), maxClientName)], "")

		// The text is copied so the rest of the request isn't kept in memory.
		s.feedLog.add(feedRequest{
			IP:     client.Addr().Unmap().WithZone(""),
			Feed:   strings.Clone(feed),
			Result: feedResult(r, sw.status),
			Client: strings.Clone(name),
		})
	}
}

// feedResult returns a description of a response's status.
func feedResult(r *http.Request, status int) string {
	switch status {
	case http.StatusOK:
		return "OK"
	case http.StatusBadRequest:
		return "Bad request"
	case http.StatusForbidden:
		return "IP not allowed"
	case http.StatusUnauthorized:
		if _, _, hasLogin := r.BasicAuth(); hasLogin || r.URL.Query().Has("token") {
			return "Wrong token"
		}
		return "No token"
	case http.StatusNotFound:
		return "Not found"
	default:
		return http.StatusText(status)
	}
}

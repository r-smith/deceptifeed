package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// TestFeedLog verifies what's recorded for requests to the threatfeed.
func TestFeedLog(t *testing.T) {
	s := newConfigServer(t)
	cfg := *s.cfg.Load()
	cfg.ThreatFeed.Access.Token = "secret-token"
	cfg.ThreatFeed.Reporting.EnableAtom = false
	s.cfg.Store(&cfg)
	handler := s.newHandler(&threatfeed.Reporter{})

	tests := []struct {
		ip, path, password string
		feed, result       string
		count              int
	}{
		{"192.168.1.20", "/plain?token=secret-token", "", "/plain", "OK", 1},
		{"192.168.1.20", "/plain", "secret-token", "/plain", "OK", 2},
		{"192.168.1.20", "/plain", "", "/plain", "No token", 1},
		{"192.168.1.20", "/plain?token=other-token", "", "/plain", "Wrong token", 1},
		{"192.168.1.20", "/plain", "other-token", "/plain", "Wrong token", 2},
		{"203.0.113.5", "/csv?token=secret-token", "", "/csv", "IP not allowed", 1},
		{"192.168.1.20", "/taxii2/?token=secret-token", "", "/taxii2/", "OK", 1},
		{"192.168.1.20", "/taxii2/api/?token=secret-token", "", "/taxii2/", "OK", 2},
		{"192.168.1.20", "/taxii2/none?token=secret-token", "", "/taxii2/", "Not found", 1},
		{"192.168.1.20", "/plain?token=secret-token&last_seen_hours=x", "", "/plain", "Bad request", 1},
		{"192.168.1.20", "/reports/daily.xml", "", "/reports/daily.xml", "Not found", 1},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(http.MethodGet, tt.path, nil)
		r.RemoteAddr = tt.ip + ":50000"
		r.Header.Set("User-Agent", strings.Repeat("a", 500))
		if tt.password != "" {
			r.SetBasicAuth("", tt.password)
		}
		handler.ServeHTTP(httptest.NewRecorder(), r)

		got := s.feedLog.list()[0]
		if got.IP.String() != tt.ip || got.Feed != tt.feed || got.Result != tt.result || got.Count != tt.count {
			t.Errorf("%s from %s: got %+v, want %s, %s, %d", tt.path, tt.ip, got, tt.feed, tt.result, tt.count)
		}
		if len(got.Client) != maxClientName {
			t.Errorf("got %d characters for the client, want %d", len(got.Client), maxClientName)
		}
	}

	// The web page shows the same entries.
	w := httptest.NewRecorder()
	s.handleLogFeed(w, nil)
	for _, want := range []string{"Requests since Deceptifeed started on", "203.0.113.5", "Wrong token"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the page doesn't have %q: %s", want, w.Body)
		}
	}

	// Web pages aren't recorded.
	count := len(s.feedLog.list())
	r := httptest.NewRequest(http.MethodGet, "/css/style.css", nil)
	r.RemoteAddr = "192.168.1.20:50000"
	handler.ServeHTTP(httptest.NewRecorder(), r)
	if got := len(s.feedLog.list()); got != count {
		t.Errorf("got %d entries after opening a web page, want %d", got, count)
	}
}

// TestFeedLogLimit verifies that the entry with the oldest request is removed if
// the log is full.
func TestFeedLogLimit(t *testing.T) {
	ip := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) }

	var l feedLog
	for i := range maxFeedRequests {
		l.add(feedRequest{IP: ip(i)})
	}
	l.add(feedRequest{IP: ip(0)})
	l.add(feedRequest{IP: ip(maxFeedRequests)})

	requests := l.list()
	if len(requests) != maxFeedRequests {
		t.Fatalf("got %d entries, want %d", len(requests), maxFeedRequests)
	}
	if got := requests[1]; got.IP != ip(0) || got.Count != 2 {
		t.Errorf("got %+v, want 2 requests from %s", got, ip(0))
	}
	if got := requests[len(requests)-1].IP; got != ip(2) {
		t.Errorf("got %s as the oldest, want %s", got, ip(2))
	}
}

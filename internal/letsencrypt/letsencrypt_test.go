package letsencrypt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/r-smith/deceptifeed/internal/certutil"
	"github.com/r-smith/deceptifeed/internal/console"
	"golang.org/x/crypto/acme"
)

const (
	testDomain = "honeypot.example.com"
	testURL    = "https://acme.test"
)

// fakeServer is a small ACME server. It's used as an http.RoundTripper, so it
// doesn't need the network.
type fakeServer struct {
	t   *testing.T
	key *ecdsa.PrivateKey

	mu        sync.Mutex // Protects the fields below.
	lifetime  time.Duration
	refuse443 bool // Whether checking the domain on port 443 fails.
	refuse80  bool // Whether checking the domain on port 80 fails.
	slow      bool // Whether nothing is found the first time it's requested.
	noAccount bool // Whether the account is never found.

	requested map[string]bool // The paths that were requested while slow is set.

	accounts map[string]bool // The public keys of the accounts.
	orders   int
	valid    bool   // Whether the domain was checked.
	invalid  bool   // Whether checking the domain failed.
	checked  string // The last way that was used to check the domain.
	problem  string // Why checking the domain failed.
	cert     []byte
}

func newFakeServer(t *testing.T) *fakeServer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeServer{t: t, key: key, lifetime: 90 * 24 * time.Hour, accounts: make(map[string]bool), requested: make(map[string]bool)}
}

// RoundTrip responds to a request.
func (s *fakeServer) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	w.Header().Set("Replay-Nonce", "nonce")
	s.serve(w, r)
	return w.Result(), nil
}

func (s *fakeServer) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Requests are signed, and the data is in the payload.
	var body struct{ Protected, Payload string }
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			s.t.Error(err)
		}
	}
	protected, _ := base64.RawURLEncoding.DecodeString(body.Protected)
	payload, _ := base64.RawURLEncoding.DecodeString(body.Payload)

	status := func(done bool, before string) string {
		switch {
		case s.invalid:
			return "invalid"
		case done:
			return "valid"
		default:
			return before
		}
	}
	reply := func(code int, format string, args ...any) {
		w.WriteHeader(code)
		fmt.Fprintf(w, format, args...)
	}

	if s.noAccount && r.URL.Path == "/new-order" {
		reply(400, `{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"Account not found"}`)
		return
	}
	if path := r.URL.Path; s.slow && r.Method == http.MethodPost && path != "/account" && !s.requested[path] {
		s.requested[path] = true
		if path == "/new-order" {
			reply(400, `{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"Account not found"}`)
		} else {
			reply(404, `{"type":"urn:ietf:params:acme:error:malformed","detail":"Not found"}`)
		}
		return
	}

	switch r.URL.Path {
	case "/dir":
		reply(200, `{"newNonce":"%[1]s/nonce","newAccount":"%[1]s/account","newOrder":"%[1]s/new-order"}`, testURL)
	case "/nonce":
	case "/account":
		var header struct{ JWK struct{ X string } }
		_ = json.Unmarshal(protected, &header)
		w.Header().Set("Location", testURL+"/account/1")
		if s.accounts[header.JWK.X] {
			reply(200, `{"status":"valid"}`)
			return
		}
		s.accounts[header.JWK.X] = true
		reply(201, `{"status":"valid"}`)
	case "/new-order":
		s.orders++
		s.valid, s.invalid, s.cert = false, false, nil
		w.Header().Set("Location", testURL+"/order")
		reply(201, `{"status":"pending","authorizations":["%[1]s/auth"],"finalize":"%[1]s/finalize"}`, testURL)
	case "/auth":
		result := status(s.valid, "pending")
		if s.invalid {
			reply(200, `{"status":"invalid","identifier":{"type":"dns","value":"%s"},"challenges":[
				{"type":"%s","token":"token","status":"invalid","error":{"type":"urn:ietf:params:acme:error:connection","detail":"%s"}}]}`,
				testDomain, s.checked, s.problem)
			return
		}
		reply(200, `{"status":"%s","identifier":{"type":"dns","value":"%s"},"challenges":[
			{"type":"http-01","url":"%[3]s/check80","token":"token","status":"pending"},
			{"type":"tls-alpn-01","url":"%[3]s/check443","token":"token","status":"pending"}]}`,
			result, testDomain, testURL)
	case "/check443":
		s.checkDomain443()
		reply(200, `{"type":"tls-alpn-01","url":"%s/check443","token":"token","status":"processing"}`, testURL)
	case "/check80":
		s.checkDomain80()
		reply(200, `{"type":"http-01","url":"%s/check80","token":"token","status":"processing"}`, testURL)
	case "/order":
		order := status(s.valid, "pending")
		if s.valid && s.cert == nil {
			order = "ready"
		}
		reply(200, `{"status":"%s","authorizations":["%[2]s/auth"],"finalize":"%[2]s/finalize","certificate":"%[2]s/cert"}`, order, testURL)
	case "/finalize":
		var request struct{ CSR string }
		_ = json.Unmarshal(payload, &request)
		s.issue(request.CSR)
		w.Header().Set("Location", testURL+"/order")
		reply(200, `{"status":"valid","certificate":"%s/cert"}`, testURL)
	case "/cert":
		_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.cert}))
	default:
		s.t.Errorf("unexpected request: %s", r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

// orderCount returns the number of requests for a certificate.
func (s *fakeServer) orderCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.orders
}

// checkDomain443 does what Let's Encrypt does when it connects to port 443.
func (s *fakeServer) checkDomain443() {
	cert := challengeCertificate(&tls.ClientHelloInfo{ServerName: "Honeypot.example.com", SupportedProtos: []string{acme.ALPNProto}})
	if cert == nil {
		s.t.Error("there's no certificate for the challenge")
	}
	if visitor := challengeCertificate(&tls.ClientHelloInfo{ServerName: testDomain, SupportedProtos: []string{"h2", "http/1.1"}}); visitor != nil {
		s.t.Error("a visitor got the certificate for the challenge")
	}
	if !IsChecking() {
		s.t.Error("IsChecking is false during a check")
	}
	s.valid, s.invalid = !s.refuse443, s.refuse443
	s.checked, s.problem = checkPort443, "443 refused"
}

// checkDomain80 does what Let's Encrypt does when it connects to port 80.
func (s *fakeServer) checkDomain80() {
	if answer, ok := ChallengeAnswer("/.well-known/acme-challenge/token"); !ok || !strings.HasPrefix(answer, "token.") {
		s.t.Errorf("got answer %q, want one that starts with the token", answer)
	}
	for _, path := range []string{"/", "/token", "/.well-known/acme-challenge/", "/.well-known/acme-challenge/other"} {
		if _, ok := ChallengeAnswer(path); ok {
			s.t.Errorf("got an answer for %s", path)
		}
	}
	s.valid, s.invalid = !s.refuse80, s.refuse80
	s.checked, s.problem = checkPort80, "80 refused"
}

// issue creates a certificate from a request.
func (s *fakeServer) issue(csr string) {
	der, _ := base64.RawURLEncoding.DecodeString(csr)
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		s.t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(int64(s.orders)),
		DNSNames:     request.DNSNames,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(s.lifetime),
	}
	s.cert, err = x509.CreateCertificate(rand.Reader, template, template, request.PublicKey, s.key)
	if err != nil {
		s.t.Fatal(err)
	}
}

// newTestCert returns a certificate that's requested from a fake server.
func newTestCert(s *fakeServer, folder string) *Cert {
	statuses.Delete(testDomain)
	return &Cert{domain: testDomain, folder: folder, acmeURL: testURL + "/dir", transport: s}
}

// serial returns a certificate's serial number, or 0 if there isn't one.
func serial(c *Cert) int64 {
	if cert := c.Certificate(); cert != nil {
		return cert.Leaf.SerialNumber.Int64()
	}
	return 0
}

// sleep advances the fake clock, and waits for everything that happens by then.
func sleep(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// TestRenew verifies that a certificate is requested, saved, and renewed when a
// third of its lifetime is left.
func TestRenew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		folder := t.TempDir()

		c := newTestCert(server, folder)
		c.start()
		sleep(time.Minute)
		if got := serial(c); got != 1 {
			t.Fatalf("got certificate %d, want 1", got)
		}
		if err := c.Certificate().Leaf.VerifyHostname(testDomain); err != nil {
			t.Error(err)
		}

		// The saved one is used after a restart.
		c.Close()
		c = newTestCert(server, folder)
		c.start()
		if got := serial(c); got != 1 {
			t.Errorf("got certificate %d after a restart, want 1", got)
		}
		sleep(59 * 24 * time.Hour)
		if server.orderCount() != 1 {
			t.Errorf("got %d orders after 59 days, want 1", server.orderCount())
		}

		// It's renewed after 60 of the 90 days.
		sleep(2 * 24 * time.Hour)
		if got := serial(c); got != 2 {
			t.Errorf("got certificate %d after 61 days, want 2", got)
		}

		// Shorter lifetimes work the same way.
		server.mu.Lock()
		server.lifetime = 45 * 24 * time.Hour
		server.mu.Unlock()
		sleep(60 * 24 * time.Hour)
		if got := serial(c); got != 3 {
			t.Errorf("got certificate %d after 121 days, want 3", got)
		}
		sleep(30 * 24 * time.Hour)
		if got := serial(c); got != 4 {
			t.Errorf("got certificate %d after 151 days, want 4", got)
		}

		c.Close()
		server.mu.Lock()
		defer server.mu.Unlock()
		if len(server.accounts) != 1 {
			t.Errorf("got %d accounts, want 1", len(server.accounts))
		}
	})
}

// TestRetry verifies that failed requests are tried again, with more time
// between them each time.
func TestRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		server.refuse443, server.refuse80 = true, true
		c := newTestCert(server, t.TempDir())
		c.start()
		defer c.Close()

		// Each time, there's an order for port 443 and another one for port 80. The
		// waits are 1, 2, 4, 8, 16, and then always 24 hours.
		start := time.Now()
		for i, hours := range []int{0, 1, 3, 7, 15, 31, 55, 79} {
			sleep(time.Until(start.Add(time.Duration(hours)*time.Hour + 30*time.Minute)))
			if got, want := server.orderCount(), 2*(i+1); got != want {
				t.Errorf("got %d orders after %d hours, want %d", got, hours, want)
			}
		}
		if got := serial(c); got != 0 {
			t.Errorf("got certificate %d, want none", got)
		}
		if got := GetStatus(testDomain); got.Err == nil || !got.ValidUntil.IsZero() || time.Until(got.RetryAt) <= 0 {
			t.Errorf("got status %+v, want an error and when it's tried again", got)
		}

		server.mu.Lock()
		server.refuse443 = false
		server.mu.Unlock()
		sleep(24 * time.Hour)
		if got := serial(c); got == 0 {
			t.Error("there's no certificate after the problem was fixed")
		}
		if got := GetStatus(testDomain); got.Err != nil {
			t.Errorf("got error %v after the problem was fixed", got.Err)
		}
	})
}

// TestPort80 verifies that port 80 is used if the check on port 443 fails.
func TestPort80(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		server.refuse443 = true
		c := newTestCert(server, t.TempDir())
		if err := c.renew(t.Context()); err != nil {
			t.Fatal(err)
		}
		if serial(c) == 0 || server.checked != checkPort80 {
			t.Errorf("got certificate %d after checking with %s, want one after %s", serial(c), server.checked, checkPort80)
		}
	})
}

// TestExpired verifies that there's time between requests even if the new
// certificates have already expired, which can happen if the clock is wrong.
func TestExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		server.lifetime = 0
		c := newTestCert(server, t.TempDir())
		c.start()
		defer c.Close()

		sleep(150 * time.Minute)
		if got := server.orderCount(); got != 3 {
			t.Errorf("got %d orders after 2.5 hours, want 3", got)
		}
	})
}

// TestRequestError verifies that the explanation is shown if a request fails, and
// that nothing is left behind.
func TestRequestError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		server.refuse443, server.refuse80 = true, true
		c := newTestCert(server, t.TempDir())

		err := c.renew(t.Context())
		if want := "port 443: 443 refused; port 80: 80 refused"; err == nil || err.Error() != want {
			t.Errorf("got error %v, want %s", err, want)
		}
		if _, exists := challengeCerts.Load(testDomain); exists {
			t.Error("the certificate for the challenge wasn't removed")
		}
		if _, ok := ChallengeAnswer("/.well-known/acme-challenge/token"); ok {
			t.Error("the answer for the challenge wasn't removed")
		}
		if IsChecking() {
			t.Error("IsChecking is true after the check")
		}
	})
}

// TestNotFound verifies that a request still works if Let's Encrypt doesn't find
// what it just created right away.
func TestNotFound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		server.slow = true
		c := newTestCert(server, t.TempDir())

		if err := c.renew(t.Context()); err != nil {
			t.Fatal(err)
		}
		if serial(c) != 1 || server.orderCount() != 1 {
			t.Errorf("got certificate %d from %d orders, want 1 from 1", serial(c), server.orderCount())
		}
		if len(server.requested) != 6 {
			t.Errorf("got requests for %v, want 6 paths", server.requested)
		}
	})
}

// TestLogRetry verifies that the reason for trying again is only logged once.
func TestLogRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		server.noAccount = true
		c := newTestCert(server, t.TempDir())

		if err := c.renew(t.Context()); err == nil || err.Error() != "Account not found" {
			t.Errorf("got error %v, want that the account wasn't found", err)
		}
		warnings := 0
		for _, entry := range console.History() {
			if strings.HasPrefix(entry.Message, "Requesting a certificate") {
				break // The newest messages are first, so this is where it started.
			}
			if strings.HasSuffix(entry.Message, "trying again: Account not found") {
				warnings++
			}
		}
		if warnings != 1 {
			t.Errorf("got %d warnings, want 1", warnings)
		}
	})
}

// TestSetupTLS verifies which certificate is used for a connection.
func TestSetupTLS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		selfSigned, err := certutil.GenerateSelfSigned("", "")
		if err != nil {
			t.Fatal(err)
		}
		cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned}}
		c := newTestCert(server, t.TempDir())
		SetupTLS(cfg, c)

		// check connects and compares the certificate's name. The domain can be blank.
		check := func(domain, want string) {
			t.Helper()
			serverConn, clientConn := net.Pipe()
			defer clientConn.Close()
			go func() {
				_ = tls.Server(serverConn, cfg).Handshake()
			}()
			conn := tls.Client(clientConn, &tls.Config{ServerName: domain, InsecureSkipVerify: true})
			if err := conn.Handshake(); err != nil {
				t.Fatal(err)
			}
			leaf := conn.ConnectionState().PeerCertificates[0]
			if got := append(leaf.DNSNames, leaf.Subject.CommonName)[0]; got != want {
				t.Errorf("with domain %q: got the certificate for %q, want %q", domain, got, want)
			}
		}

		check(testDomain, "localhost")
		check("", "localhost")
		if got := GetStatus(testDomain); !got.ValidUntil.IsZero() {
			t.Errorf("got status %+v, want no certificate", got)
		}
		c.start()
		defer c.Close()
		sleep(time.Minute)
		check(testDomain, testDomain)
		check("", testDomain)
		check("other.example.com", testDomain)
		if got := GetStatus(testDomain); !got.ValidUntil.Equal(c.Certificate().Leaf.NotAfter) || got.Err != nil {
			t.Errorf("got status %+v, want a valid certificate", got)
		}

		// A honeypot without a domain only responds to the check.
		cfg = &tls.Config{Certificates: []tls.Certificate{selfSigned}}
		SetupTLS(cfg, nil)
		check(testDomain, "localhost")
	})
}

// TestSameDomain verifies that a certificate is only requested once if more than
// one honeypot uses the same domain.
func TestSameDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newFakeServer(t)
		folder := t.TempDir()
		a, b := newTestCert(server, folder), newTestCert(server, folder)
		a.start()
		b.start()
		sleep(time.Minute)
		if serial(a) != 1 || serial(b) != 1 || server.orderCount() != 1 {
			t.Errorf("got certificates %d and %d from %d orders, want the same one", serial(a), serial(b), server.orderCount())
		}
		a.Close()
		b.Close()
	})
}

// TestAccountKey verifies that the account's key is reused, and that a damaged
// file isn't replaced.
func TestAccountKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), accountKeyFile)
	created, err := loadOrCreateAccountKey(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := loadOrCreateAccountKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !created.(*ecdsa.PrivateKey).Equal(loaded) {
		t.Error("the loaded key is different")
	}

	if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateAccountKey(path); err == nil {
		t.Error("got no error for a damaged file")
	}
	if _, err := loadOrCreateAccountKey(filepath.Join(t.TempDir(), "missing", accountKeyFile)); err == nil {
		t.Error("got no error if the file can't be saved")
	}
}

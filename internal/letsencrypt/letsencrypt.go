// Package letsencrypt gets certificates from Let's Encrypt and renews them.
package letsencrypt

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r-smith/deceptifeed/internal/console"
	"golang.org/x/crypto/acme"
)

const (
	// firstRetry is how long to wait before trying again if a request fails. It
	// doubles each time, up to maxWait.
	firstRetry = 1 * time.Hour

	// maxWait is the longest time between checking if there's something to do.
	maxWait = 24 * time.Hour

	// requestTimeout is the maximum time for a request.
	requestTimeout = 5 * time.Minute
)

// requestMu makes sure there's only one request at a time.
var requestMu sync.Mutex

// Cert is a certificate for a domain. It's renewed until Close is called.
type Cert struct {
	domain  string
	folder  string // Where the certificate and the account's key are saved.
	acmeURL string
	current atomic.Pointer[tls.Certificate]
	cancel  context.CancelFunc

	// transport sends requests. Tests replace it.
	transport http.RoundTripper
}

// statuses has the Status of each domain.
var statuses sync.Map

// Status describes a domain's certificate.
type Status struct {
	ValidUntil time.Time // Zero if there isn't a valid certificate.
	Err        error     // Why the last request failed, or nil if it didn't.
	RetryAt    time.Time // When a failed request is tried again.
}

// GetStatus returns the status of a domain's certificate.
func GetStatus(domain string) Status {
	value, _ := statuses.Load(domain)
	status, _ := value.(Status)
	if time.Now().After(status.ValidUntil) {
		status.ValidUntil = time.Time{}
	}
	return status
}

// Retry returns when a failed request is tried again, as text.
func (s Status) Retry() string {
	if s.RetryAt.Format(time.DateOnly) == time.Now().Format(time.DateOnly) {
		return s.RetryAt.Format("at 3:04 PM")
	}
	return s.RetryAt.Format("on January 2 at 3:04 PM")
}

// Start returns the certificate for a domain. If one isn't saved in the folder,
// it's requested in the background. If acmeURL isn't blank, that server is used
// instead of Let's Encrypt, and its files are saved in their own folder.
func Start(domain, folder, acmeURL string) *Cert {
	if acmeURL == "" {
		acmeURL = acme.LetsEncryptURL
	} else if u, err := url.Parse(acmeURL); err == nil {
		folder = filepath.Join(folder, u.Hostname())
	}
	c := &Cert{domain: domain, folder: folder, acmeURL: acmeURL, transport: http.DefaultTransport}
	c.start()
	return c
}

// start loads the certificate and begins renewing it.
func (c *Cert) start() {
	if cert, err := c.load(); err == nil {
		c.current.Store(cert)
	} else if !errors.Is(err, fs.ErrNotExist) {
		console.Warning(console.HTTP, "Couldn't use the saved certificate for %s: %v", c.domain, err)
	}
	c.setStatus(nil, time.Time{})

	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	go c.run(ctx)
}

// Close stops renewing the certificate.
func (c *Cert) Close() {
	c.cancel()
}

// Certificate returns the current certificate, or nil if there isn't one yet.
func (c *Cert) Certificate() *tls.Certificate {
	return c.current.Load()
}

// setStatus updates the domain's status. If a request failed, err is the reason.
func (c *Cert) setStatus(err error, retryAt time.Time) Status {
	status := Status{Err: err, RetryAt: retryAt}
	if cert := c.current.Load(); cert != nil {
		status.ValidUntil = cert.Leaf.NotAfter.Local()
	}
	statuses.Store(c.domain, status)
	return status
}

// SetupTLS changes a TLS configuration to respond when Let's Encrypt checks a
// domain, and to use a certificate from Let's Encrypt. The current one is used
// until there is one, or if c is nil.
func SetupTLS(cfg *tls.Config, c *Cert) {
	fallback := cfg.Certificates[0]

	// If Certificates is set, GetCertificate isn't called for clients that don't
	// send a domain name.
	cfg.Certificates = nil
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if challenge := challengeCertificate(hello); challenge != nil {
			return challenge, nil
		}
		if c != nil && c.Certificate() != nil {
			return c.Certificate(), nil
		}
		return &fallback, nil
	}
	cfg.NextProtos = append(cfg.NextProtos, acme.ALPNProto)
}

// run requests a new certificate whenever it's time to, until ctx is canceled.
func (c *Cert) run(ctx context.Context) {
	retry := firstRetry
	for {
		wait := time.Until(renewTime(c.current.Load()))
		if wait <= 0 {
			err := c.renew(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				wait = retry
				retry = min(retry*2, maxWait)
				status := c.setStatus(err, time.Now().Add(wait))
				console.Error(console.HTTP, "Couldn't get a certificate for %s, trying again %s: %v", c.domain, status.Retry(), err)
			} else {
				c.setStatus(nil, time.Time{})
				retry = firstRetry
				wait = max(time.Until(renewTime(c.current.Load())), firstRetry)
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(min(wait, maxWait)):
		}
	}
}

// renew replaces the current certificate with a new one.
func (c *Cert) renew(ctx context.Context) error {
	requestMu.Lock()
	defer requestMu.Unlock()

	// Another honeypot with the same domain may have just renewed it.
	if cert, err := c.load(); err == nil && time.Now().Before(renewTime(cert)) {
		c.current.Store(cert)
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	console.Info(console.HTTP, "Requesting a certificate for %s from Let's Encrypt", c.domain)
	certPEM, keyPEM, err := c.request(ctx)
	if err != nil {
		return err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	c.current.Store(&cert)
	console.Info(console.HTTP, "Got a certificate for %s, valid until %s", c.domain, cert.Leaf.NotAfter.Local().Format("January 2, 2006"))

	if err := c.save(certPEM, keyPEM); err != nil {
		console.Warning(console.HTTP, "Couldn't save the certificate for %s, so a new one will be requested on the next start: %v", c.domain, err)
	} else {
		console.Info(console.HTTP, "Certificate and private key saved to '%s'", c.folder)
	}
	return nil
}

// renewTime returns when to renew a certificate, which is when a third of its
// lifetime is left. It's in the past if there's no certificate.
func renewTime(cert *tls.Certificate) time.Time {
	if cert == nil {
		return time.Time{}
	}
	lifetime := cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore)
	return cert.Leaf.NotAfter.Add(-lifetime / 3)
}

// certPath returns the path of the certificate file.
func (c *Cert) certPath() string {
	return filepath.Join(c.folder, c.domain+".crt")
}

// keyPath returns the path of the certificate's private key file.
func (c *Cert) keyPath() string {
	return filepath.Join(c.folder, c.domain+".key")
}

// load returns the saved certificate.
func (c *Cert) load() (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(c.certPath(), c.keyPath())
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

// save saves a certificate and its private key.
func (c *Cert) save(certPEM, keyPEM []byte) error {
	if err := writeFile(c.keyPath(), keyPEM, 0600); err != nil {
		return err
	}
	return writeFile(c.certPath(), certPEM, 0644)
}

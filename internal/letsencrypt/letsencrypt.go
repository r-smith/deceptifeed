// Package letsencrypt gets certificates from Let's Encrypt and renews them.
package letsencrypt

import (
	"context"
	"crypto/tls"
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

	// httpClient is only set by tests.
	httpClient *http.Client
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
	c := &Cert{domain: domain, folder: folder, acmeURL: acmeURL}
	c.start()
	return c
}

// start loads the certificate and begins renewing it.
func (c *Cert) start() {
	if cert, err := c.load(); err == nil {
		c.current.Store(cert)
	}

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

// SetupTLS changes a TLS configuration to use the certificate. Its current one is
// used until there's a certificate from Let's Encrypt.
func (c *Cert) SetupTLS(cfg *tls.Config) {
	fallback := cfg.Certificates[0]

	// If Certificates is set, GetCertificate isn't called for clients that don't
	// send a domain name.
	cfg.Certificates = nil
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if challenge := challengeCertificate(hello); challenge != nil {
			return challenge, nil
		}
		if current := c.Certificate(); current != nil {
			return current, nil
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
				console.Error(console.HTTP, "Couldn't get a certificate for %s, trying again at %s: %v", c.domain, time.Now().Add(wait).Format("3:04 PM"), err)
			} else {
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

package letsencrypt

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/r-smith/deceptifeed/internal/console"
	"golang.org/x/crypto/acme"
)

// accountKeyFile is the file with the private key for the Let's Encrypt account.
const accountKeyFile = "letsencrypt.key"

// The ways that Let's Encrypt can check a domain.
const (
	checkPort443 = "tls-alpn-01"
	checkPort80  = "http-01"
)

// These are only used while Let's Encrypt is checking a domain.
var (
	// checking is whether a domain is being checked.
	checking atomic.Bool

	// challengeCerts has a *tls.Certificate for each domain checked on port 443.
	challengeCerts sync.Map

	// challengeAnswers has the text for each path requested on port 80.
	challengeAnswers sync.Map
)

// IsChecking returns whether Let's Encrypt is checking a domain. It connects from
// several IPs, and they can't be recognized.
func IsChecking() bool {
	return checking.Load()
}

// ChallengeAnswer returns the text to respond with if a request is from Let's
// Encrypt checking a domain.
func ChallengeAnswer(path string) (answer string, ok bool) {
	if !strings.HasPrefix(path, "/.well-known/acme-challenge/") {
		return "", false
	}
	value, ok := challengeAnswers.Load(path)
	if !ok {
		return "", false
	}
	return value.(string), true
}

// challengeCertificate returns the certificate to use if a connection is from
// Let's Encrypt checking a domain, or nil if it isn't.
func challengeCertificate(hello *tls.ClientHelloInfo) *tls.Certificate {
	if len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != acme.ALPNProto {
		return nil
	}
	cert, _ := challengeCerts.Load(strings.ToLower(hello.ServerName))
	challenge, _ := cert.(*tls.Certificate)
	return challenge
}

// request gets a new certificate. It returns the certificate and its private key
// in PEM format.
func (c *Cert) request(ctx context.Context) (certPEM, keyPEM []byte, err error) {
	if err := os.MkdirAll(c.folder, 0755); err != nil {
		return nil, nil, err
	}
	accountKeyPath := filepath.Join(c.folder, accountKeyFile)
	accountKey, err := loadOrCreateAccountKey(accountKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("the key for the Let's Encrypt account: %w", err)
	}
	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: c.acmeURL,
		HTTPClient:   &http.Client{Transport: &retryTransport{RoundTripper: c.transport}},
		UserAgent:    "deceptifeed",
	}
	_, err = client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err == nil {
		console.Info(console.HTTP, "Created a Let's Encrypt account, key saved to '%s'", accountKeyPath)
	} else if !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, simplify(err)
	}

	order, err := c.authorize(ctx, client)
	if err != nil {
		return nil, nil, simplify(err)
	}

	// Every client supports RSA, but some older ones don't support ECDSA.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{c.domain}}, key)
	if err != nil {
		return nil, nil, err
	}
	chain, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, nil, simplify(err)
	}

	var buf bytes.Buffer
	for _, der := range chain {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyPEM, err = encodeKey(key)
	if err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), keyPEM, nil
}

// retryTransport has the client try again when Let's Encrypt can't find an
// account, order, or certificate. It can take a few seconds until it finds one
// that was just created.
type retryTransport struct {
	http.RoundTripper
	reason string // The last reason that was logged.
}

// RoundTrip sends a request. If something wasn't found, it changes the response's
// status to one that the client tries again.
func (t *retryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := t.RoundTripper.RoundTrip(r)
	if err != nil || r.Method == http.MethodHead || res.StatusCode < 400 {
		return res, err
	}

	body, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(body))

	notFound := res.StatusCode == http.StatusNotFound || bytes.Contains(body, []byte("acme:error:accountDoesNotExist"))
	if notFound && r.Method == http.MethodPost {
		res.StatusCode = http.StatusServiceUnavailable
	}
	if res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests {
		t.logRetry(res.Status, body)
	}
	return res, nil
}

// logRetry logs why a request is tried again. It's only logged once if it happens
// repeatedly for the same reason.
func (t *retryTransport) logRetry(status string, body []byte) {
	reason := status
	var problem struct{ Detail string }
	if err := json.Unmarshal(body, &problem); err == nil && problem.Detail != "" {
		reason = problem.Detail
	}
	if reason != t.reason {
		t.reason = reason
		console.Warning(console.HTTP, "Let's Encrypt isn't ready, trying again: %s", reason)
	}
}

// authorize proves to Let's Encrypt that the domain is ours. It tries port 443
// first, and then port 80. It returns an order that's ready for a certificate.
func (c *Cert) authorize(ctx context.Context, client *acme.Client) (*acme.Order, error) {
	order, err443 := c.authorizeWith(ctx, client, checkPort443)
	if _, ok := errors.AsType[*acme.AuthorizationError](err443); !ok {
		return order, err443 // It worked, or the problem isn't the check.
	}
	order, err80 := c.authorizeWith(ctx, client, checkPort80)
	if err80 == nil {
		return order, nil
	}

	err443, err80 = simplify(err443), simplify(err80)
	if err443.Error() == err80.Error() {
		return nil, err443
	}
	return nil, fmt.Errorf("port 443: %w; port 80: %w", err443, err80)
}

// authorizeWith proves that the domain is ours with one of the ways to check it.
func (c *Cert) authorizeWith(ctx context.Context, client *acme.Client, check string) (*acme.Order, error) {
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(c.domain))
	if err != nil {
		return nil, err
	}

	for _, url := range order.AuthzURLs {
		auth, err := client.GetAuthorization(ctx, url)
		if err != nil {
			return nil, err
		}
		if auth.Status == acme.StatusValid {
			continue // It was checked recently.
		}
		if err := c.answerChallenge(ctx, client, auth, check); err != nil {
			return nil, err
		}
	}
	return client.WaitOrder(ctx, order.URI)
}

// answerChallenge has Let's Encrypt check the domain, and waits for the result.
func (c *Cert) answerChallenge(ctx context.Context, client *acme.Client, auth *acme.Authorization, check string) error {
	for _, challenge := range auth.Challenges {
		if challenge.Type != check {
			continue
		}

		port := 80
		if check == checkPort443 {
			port = 443
			cert, err := client.TLSALPN01ChallengeCert(challenge.Token, c.domain)
			if err != nil {
				return err
			}
			challengeCerts.Store(c.domain, &cert)
			defer challengeCerts.Delete(c.domain)
		} else {
			answer, err := client.HTTP01ChallengeResponse(challenge.Token)
			if err != nil {
				return err
			}
			path := client.HTTP01ChallengePath(challenge.Token)
			challengeAnswers.Store(path, answer)
			defer challengeAnswers.Delete(path)
		}
		checking.Store(true)
		defer checking.Store(false)

		if _, err := client.Accept(ctx, challenge); err != nil {
			return err
		}
		_, err := client.WaitAuthorization(ctx, auth.URI)
		if err == nil {
			console.Info(console.HTTP, "Let's Encrypt verified %s on port %d", c.domain, port)
		} else if ctx.Err() == nil {
			console.Warning(console.HTTP, "Let's Encrypt couldn't verify %s on port %d: %v", c.domain, port, simplify(err))
		}
		return err
	}
	return fmt.Errorf("Let's Encrypt can't check this domain with %s", check)
}

// simplify returns only the explanation from Let's Encrypt if an error has one.
func simplify(err error) error {
	if authErr, ok := errors.AsType[*acme.AuthorizationError](err); ok && len(authErr.Errors) > 0 {
		err = authErr.Errors[0]
	}
	if acmeErr, ok := errors.AsType[*acme.Error](err); ok && acmeErr.Detail != "" {
		return errors.New(acmeErr.Detail)
	}
	return err
}

// loadOrCreateAccountKey returns the private key for the Let's Encrypt account.
// It's created if the file doesn't exist.
func loadOrCreateAccountKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		data, err := encodeKey(key)
		if err != nil {
			return nil, err
		}
		return key, writeFile(path, data, 0600)
	}
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("'%s' isn't in PEM format", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("'%s' isn't a supported type of key", path)
	}
	return signer, nil
}

// encodeKey returns a private key in PEM format.
func encodeKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// writeFile saves a file without leaving a partial one if it fails.
func writeFile(path string, data []byte, mode fs.FileMode) error {
	tmpFile := path + ".tmp"
	if err := os.WriteFile(tmpFile, data, mode); err != nil {
		return err
	}
	return os.Rename(tmpFile, path)
}

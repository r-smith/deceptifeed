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
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/acme"
)

// accountKeyFile is the file with the private key for the Let's Encrypt account.
const accountKeyFile = "letsencrypt.key"

// challenges has the certificates to use while Let's Encrypt is checking a
// domain. The keys are domains, and the values are *tls.Certificate.
var challenges sync.Map

// challengeCertificate returns the certificate to use if a connection is from
// Let's Encrypt checking a domain, or nil if it isn't.
func challengeCertificate(hello *tls.ClientHelloInfo) *tls.Certificate {
	if len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != acme.ALPNProto {
		return nil
	}
	cert, _ := challenges.Load(strings.ToLower(hello.ServerName))
	challenge, _ := cert.(*tls.Certificate)
	return challenge
}

// request gets a new certificate. It returns the certificate and its private key
// in PEM format.
func (c *Cert) request(ctx context.Context) (certPEM, keyPEM []byte, err error) {
	if err := os.MkdirAll(c.folder, 0755); err != nil {
		return nil, nil, err
	}
	accountKey, err := loadOrCreateAccountKey(filepath.Join(c.folder, accountKeyFile))
	if err != nil {
		return nil, nil, fmt.Errorf("the key for the Let's Encrypt account: %w", err)
	}
	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: c.acmeURL,
		HTTPClient:   c.httpClient,
		UserAgent:    "deceptifeed",
	}
	if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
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

// authorize proves to Let's Encrypt that the domain is ours. It returns an order
// that's ready for a certificate.
func (c *Cert) authorize(ctx context.Context, client *acme.Client) (*acme.Order, error) {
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
		if err := c.answerChallenge(ctx, client, auth); err != nil {
			return nil, err
		}
	}
	return client.WaitOrder(ctx, order.URI)
}

// answerChallenge has Let's Encrypt check the domain by connecting to port 443,
// and waits for the result.
func (c *Cert) answerChallenge(ctx context.Context, client *acme.Client, auth *acme.Authorization) error {
	for _, challenge := range auth.Challenges {
		if challenge.Type != "tls-alpn-01" {
			continue
		}

		cert, err := client.TLSALPN01ChallengeCert(challenge.Token, c.domain)
		if err != nil {
			return err
		}
		challenges.Store(c.domain, &cert)
		defer challenges.Delete(c.domain)

		if _, err := client.Accept(ctx, challenge); err != nil {
			return err
		}
		_, err = client.WaitAuthorization(ctx, auth.URI)
		return err
	}
	return errors.New("Let's Encrypt didn't offer to check the domain on port 443")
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

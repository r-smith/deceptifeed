package web

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/r-smith/deceptifeed/internal/certutil"
	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// listener is an open port for the web interface. It serves the web pages once
// it's passed to serve.
type listener struct {
	*net.TCPListener
	port uint16
	cert *tls.Certificate // Set if using HTTPS.

	srv     *http.Server
	stopped chan struct{} // Closed when srv stops accepting connections.
}

// Close stops accepting connections, but keeps the port open. This allows
// switching between HTTP and HTTPS on the same port.
func (l *listener) Close() error {
	return l.SetDeadline(time.Now())
}

// listen opens the port and loads the certificate for the given settings. The
// current port is reused if it hasn't changed.
func (s *webServer) listen(feed config.ThreatFeed) (*listener, error) {
	l := &listener{port: feed.Port, stopped: make(chan struct{})}

	if feed.EnableTLS {
		cert, err := loadCertificate(feed.CertPath, feed.KeyPath)
		if err != nil {
			return nil, err
		}
		l.cert = cert
	}

	if s.current != nil && s.current.port == l.port {
		l.TCPListener = s.current.TCPListener
		return l, nil
	}

	open, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(int(l.port))))
	if err != nil {
		return nil, err
	}
	l.TCPListener = open.(*net.TCPListener)
	return l, nil
}

// serve starts serving the web pages on a new listener. It replaces the current
// listener. Requests that are in progress are allowed to finish.
func (s *webServer) serve(l *listener) {
	if old := s.current; old != nil {
		go old.srv.Shutdown(context.Background())
		<-old.stopped
		if old.TCPListener == l.TCPListener {
			// Accept connections again.
			_ = l.SetDeadline(time.Time{})
		} else {
			_ = old.TCPListener.Close()
		}
	}
	s.current = l

	l.srv = &http.Server{
		Handler:      s.handler,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  0,
	}
	protocol := "http"
	if l.cert != nil {
		protocol = "https"
		l.srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*l.cert}}
	}
	console.Info(
		console.Feed,
		"Threatfeed is active and listening on port %d (%s://%s:%d)",
		l.port, protocol, config.GetHostIP(), l.port,
	)

	go func() {
		var err error
		if l.cert != nil {
			err = l.srv.ServeTLS(l, "", "")
		} else {
			err = l.srv.Serve(l)
		}
		close(l.stopped)

		if !errors.Is(err, http.ErrServerClosed) {
			console.Error(console.Feed, "Threatfeed stopped on port %d: %v", l.port, err)
			close(s.failed)
		}
	}()
}

// loadCertificate loads a certificate and private key. If the files don't
// exist, a self-signed certificate is created.
func loadCertificate(certPath string, keyPath string) (*tls.Certificate, error) {
	cert, status, err := certutil.GetCertificate(certPath, keyPath)

	if status == certutil.Generated {
		console.Info(console.Feed, "Generated self-signed TLS certificate")
	}

	if err != nil {
		if _, ok := errors.AsType[*certutil.SaveError](err); !ok {
			return nil, err
		}
		// If failed to save, print a warning and continue.
		console.Warning(console.Feed, "Failed to save certificate to disk; generated cert will not persist: %v", err)
	} else if status == certutil.Generated && certPath != "" && keyPath != "" {
		console.Info(console.Feed, "Certificate saved to '%s'", certPath)
		console.Info(console.Feed, "Private key saved to '%s'", keyPath)
	}
	return &cert, nil
}

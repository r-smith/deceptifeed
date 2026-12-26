package web

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r-smith/deceptifeed/internal/certutil"
	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/honeypot"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
	"golang.org/x/net/websocket"
)

// webServer provides the web page handlers with access to the threatfeed, the
// honeypots, the application configuration, and the web interface password.
type webServer struct {
	db        *threatfeed.DB
	auth      *auth
	honeypots *honeypot.Manager

	// cfg holds the current settings. It's replaced when settings are changed.
	cfg atomic.Pointer[config.Config]

	// saveMu allows only one change to the settings at a time.
	saveMu sync.Mutex
}

// Start initializes and starts the threatfeed server. The server provides an
// API to retrieve IP addresses observed interacting with the honeypot servers.
func Start(c *config.Config, db *threatfeed.DB, monitor *logmonitor.Monitor, honeypots *honeypot.Manager) {
	// Don't serve the threatfeed if the saved database couldn't be loaded.
	rpt := db.Start()
	if rpt == nil {
		return
	}

	// Handle WebSocket clients in the web UI (/live).
	go broadcastLogsToClients(monitor.Channel)

	// Load the web interface password.
	pw := newAuth(filepath.Join(filepath.Dir(c.FilePath), authFileName))
	if pw.loadErr != nil {
		console.Error(console.Feed, "Failed to load the web interface password: %v", pw.loadErr)
	}

	// Setup HTTP configuration and start the server.
	web := &webServer{db: db, auth: pw, honeypots: honeypots}
	web.cfg.Store(c)
	srv := &http.Server{
		Addr:         net.JoinHostPort("", strconv.Itoa(int(c.ThreatFeed.Port))),
		Handler:      web.newHandler(rpt),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  0,
	}
	web.startServer(srv, c.ThreatFeed.EnableTLS)
}

// startServer initializes the network listener and begins serving clients.
func (s *webServer) startServer(srv *http.Server, useTLS bool) {
	// Start the listener.
	l, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		console.Error(console.Feed, "Failed to start threatfeed on port %d: %v", s.cfg.Load().ThreatFeed.Port, err)
		return
	}

	// Determine protocol and setup certificates if using HTTPS.
	protocol := "http"
	if useTLS {
		protocol = "https"
		if err := s.configureTLS(srv); err != nil {
			console.Error(console.Feed, "Failed to start threatfeed on port %d: Cert initialization failed: %v", s.cfg.Load().ThreatFeed.Port, err)
			return
		}
	}

	console.Info(
		console.Feed,
		"Threatfeed is active and listening on port %d (%s://%s:%d)",
		s.cfg.Load().ThreatFeed.Port, protocol, config.GetHostIP(), s.cfg.Load().ThreatFeed.Port,
	)

	// Start the server.
	var serveErr error
	if useTLS {
		serveErr = srv.ServeTLS(l, "", "")
	} else {
		serveErr = srv.Serve(l)
	}

	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		console.Error(console.Feed, "Threatfeed stopped on port %d: %v", s.cfg.Load().ThreatFeed.Port, serveErr)
	}
}

// configureTLS prepares the server's TLS configuration. It attempts to load
// existing certificates from the paths in the threatfeed configuration. If
// missing, self-signed certificates are generated.
func (s *webServer) configureTLS(srv *http.Server) error {
	// Load existing certificate and key. Generate self-signed cert if missing.
	cert, status, err := certutil.GetCertificate(s.cfg.Load().ThreatFeed.CertPath, s.cfg.Load().ThreatFeed.KeyPath)

	if status == certutil.Generated {
		console.Info(console.Feed, "Generated self-signed TLS certificate")
	}

	if err != nil {
		if _, ok := errors.AsType[*certutil.SaveError](err); ok {
			// If failed to save, print a warning and continue.
			console.Warning(console.Feed, "Failed to save certificate to disk; generated cert will not persist: %v", err)
		} else {
			return err
		}
	} else if status == certutil.Generated && s.cfg.Load().ThreatFeed.CertPath != "" && s.cfg.Load().ThreatFeed.KeyPath != "" {
		console.Info(console.Feed, "Certificate saved to '%s'", s.cfg.Load().ThreatFeed.CertPath)
		console.Info(console.Feed, "Private key saved to '%s'", s.cfg.Load().ThreatFeed.KeyPath)
	}

	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	return nil
}

// newHandler constructs the primary mux for the threatfeed server. It maps URL
// patterns to their respective handlers.
func (s *webServer) newHandler(rpt *threatfeed.Reporter) http.Handler {
	mux := http.NewServeMux()

	// Pages that don't need a login.
	mux.HandleFunc("GET /", enforcePrivateIP(handleNotFound))
	mux.HandleFunc("GET /css/style.css", enforcePrivateIP(handleCSS))
	mux.HandleFunc("GET /setup", enforcePrivateIP(s.handleSetup))
	mux.HandleFunc("POST /setup", enforcePrivateIP(s.handleSetupSubmit))
	mux.HandleFunc("GET /login", enforcePrivateIP(s.handleLogin))
	mux.HandleFunc("POST /login", enforcePrivateIP(s.handleLoginSubmit))
	mux.HandleFunc("POST /logout", enforcePrivateIP(s.handleLogout))
	// Web UI.
	mux.HandleFunc("GET /{$}", enforcePrivateIP(s.requireLogin(handleHome)))
	mux.HandleFunc("GET /docs", enforcePrivateIP(s.requireLogin(handleDocs)))
	mux.HandleFunc("GET /config", enforcePrivateIP(s.requireLogin(s.handleConfig)))
	mux.HandleFunc("GET /config/exclude-list", enforcePrivateIP(s.requireLogin(s.handleExcludeList)))
	mux.HandleFunc("POST /config/exclude-list", enforcePrivateIP(s.requireLogin(s.handleExcludeListSubmit)))
	mux.HandleFunc("GET /config/threatfeed", enforcePrivateIP(s.requireLogin(s.handleThreatFeed)))
	mux.HandleFunc("POST /config/threatfeed", enforcePrivateIP(s.requireLogin(s.handleThreatFeedSubmit)))
	mux.HandleFunc("GET /config/honeypot/{port}", enforcePrivateIP(s.requireLogin(s.handleHoneypot)))
	mux.HandleFunc("POST /config/honeypot/{port}", enforcePrivateIP(s.requireLogin(s.handleHoneypotSubmit)))
	mux.HandleFunc("POST /config/honeypot/{port}/delete", enforcePrivateIP(s.requireLogin(s.handleDeleteHoneypot)))
	mux.HandleFunc("GET /config/honeypot/new", enforcePrivateIP(s.requireLogin(s.handleNewHoneypot)))
	mux.HandleFunc("POST /config/honeypot/new", enforcePrivateIP(s.requireLogin(s.handleNewHoneypotSubmit)))
	mux.HandleFunc("GET /live", enforcePrivateIP(s.requireLogin(handleLiveIndex)))
	mux.HandleFunc("GET /live-ws", s.requireLogin(websocket.Server{Handler: handleWebSocket, Handshake: checkOrigin}.ServeHTTP))
	mux.HandleFunc("GET /webfeed", enforcePrivateIP(s.requireLogin(disableCache(s.handleHTML))))
	mux.HandleFunc("GET /logs", enforcePrivateIP(s.requireLogin(handleLogsMain)))
	mux.HandleFunc("GET /logs/{logtype}", enforcePrivateIP(s.requireLogin(s.handleLogs)))
	mux.HandleFunc("GET /logs/{logtype}/{subtype}", enforcePrivateIP(s.requireLogin(s.handleLogs)))
	// Threatfeed.
	mux.HandleFunc("GET /plain", enforcePrivateIP(disableCache(s.handlePlain)))
	mux.HandleFunc("GET /text", enforcePrivateIP(disableCache(s.handlePlain)))
	mux.HandleFunc("GET /csv", enforcePrivateIP(disableCache(s.handleCSV)))
	mux.HandleFunc("GET /json", enforcePrivateIP(disableCache(s.handleJSON)))
	mux.HandleFunc("GET /stix", enforcePrivateIP(disableCache(s.handleSTIX)))
	mux.HandleFunc("GET /reports/{type}", enforcePrivateIP(rpt.ServeReport))
	// TAXII.
	mux.HandleFunc("GET /taxii2/", enforcePrivateIP(handleNotFound))
	mux.HandleFunc("POST /taxii2/", enforcePrivateIP(handleNotFound))
	mux.HandleFunc("DELETE /taxii2/", enforcePrivateIP(handleNotFound))
	mux.HandleFunc("GET /taxii2/{$}", enforcePrivateIP(handleTAXIIDiscovery))
	mux.HandleFunc("GET /taxii2/api/{$}", enforcePrivateIP(handleTAXIIRoot))
	mux.HandleFunc("GET /taxii2/api/collections/{$}", enforcePrivateIP(handleTAXIICollections))
	mux.HandleFunc("GET /taxii2/api/collections/{id}/{$}", enforcePrivateIP(handleTAXIICollections))
	mux.HandleFunc("GET /taxii2/api/collections/{id}/objects/{$}", enforcePrivateIP(disableCache(s.handleTAXIIObjects)))

	// Reject forms submitted from other websites.
	return http.NewCrossOriginProtection().Handler(mux)
}

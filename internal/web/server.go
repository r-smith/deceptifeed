package web

import (
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/honeypot"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/notify"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
	"golang.org/x/net/websocket"
)

// webServer provides the web page handlers with access to the threatfeed, the
// honeypots, the notifications, the application configuration, and the web
// interface password.
type webServer struct {
	db        *threatfeed.DB
	auth      *auth
	honeypots *honeypot.Manager
	notifier  *notify.Notifier

	// cfg holds the current settings. It's replaced when settings are changed.
	cfg atomic.Pointer[config.Config]

	// saveMu allows only one change to the settings at a time.
	saveMu sync.Mutex

	// feedLog has the latest requests for the threatfeed and Atom reports.
	feedLog feedLog

	// handler serves the web pages.
	handler http.Handler

	// listenMu allows only one change to the listener at a time.
	listenMu sync.Mutex

	// current is the listener that's in use.
	current *listener

	// failed is closed if the server stops because of an error.
	failed chan struct{}
}

// Start initializes and starts the threatfeed server. The server provides an
// API to retrieve IP addresses observed interacting with the honeypot servers.
// It blocks while the server is running.
func Start(c *config.Config, db *threatfeed.DB, monitor *logmonitor.Monitor, honeypots *honeypot.Manager) {
	notifier := notify.New(c.Notifications)

	// Don't serve the threatfeed if the saved database couldn't be loaded.
	rpt := db.Start(notifier)
	if rpt == nil {
		return
	}

	// Handle WebSocket clients in the web UI (/live).
	go broadcastLogsToClients(monitor.Channel)

	// Load the web interface password.
	pw := newAuth(filepath.Join(filepath.Dir(c.FilePath), authFileName))
	if pw.loadErr != nil {
		console.Error(console.Feed, "Couldn't load the web interface password: %v", pw.loadErr)
	}

	web := &webServer{db: db, auth: pw, honeypots: honeypots, notifier: notifier, failed: make(chan struct{})}
	web.cfg.Store(c)
	web.handler = web.newHandler(rpt)

	l, err := web.listen(c.ThreatFeed)
	if err != nil {
		console.Error(console.Feed, "Couldn't start the threat feed on port %d: %v", c.ThreatFeed.Port, err)
		return
	}
	web.serve(l)
	<-web.failed
}

// newHandler constructs the primary mux for the threatfeed server. It maps URL
// patterns to their respective handlers.
func (s *webServer) newHandler(rpt *threatfeed.Reporter) http.Handler {
	mux := http.NewServeMux()

	// Pages that don't need a login.
	mux.HandleFunc("GET /", enforcePrivateIP(handleNotFound))
	mux.HandleFunc("GET /css/style.css", enforcePrivateIP(serveFile("css/style.css")))
	mux.HandleFunc("GET /favicon.svg", enforcePrivateIP(serveFile("favicon.svg")))
	mux.HandleFunc("GET /setup", enforcePrivateIP(s.handleSetup))
	mux.HandleFunc("POST /setup", enforcePrivateIP(s.handleSetupSubmit))
	mux.HandleFunc("GET /login", enforcePrivateIP(s.handleLogin))
	mux.HandleFunc("POST /login", enforcePrivateIP(s.handleLoginSubmit))
	mux.HandleFunc("POST /logout", enforcePrivateIP(s.handleLogout))
	// Web UI.
	mux.HandleFunc("GET /{$}", enforcePrivateIP(s.requireLogin(s.handleHome)))
	mux.HandleFunc("GET /docs", enforcePrivateIP(s.requireLogin(s.handleDocs)))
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
	mux.HandleFunc("GET /config/rss", enforcePrivateIP(s.requireLogin(s.handleAtom)))
	mux.HandleFunc("POST /config/rss", enforcePrivateIP(s.requireLogin(s.handleAtomSubmit)))
	mux.HandleFunc("GET /config/alert/{id}", enforcePrivateIP(s.requireLogin(s.handleAlert)))
	mux.HandleFunc("POST /config/alert/{id}", enforcePrivateIP(s.requireLogin(s.handleAlertSubmit)))
	mux.HandleFunc("POST /config/alert/{id}/delete", enforcePrivateIP(s.requireLogin(s.handleDeleteAlert)))
	mux.HandleFunc("GET /config/alert/new", enforcePrivateIP(s.requireLogin(s.handleNewAlert)))
	mux.HandleFunc("POST /config/alert/new", enforcePrivateIP(s.requireLogin(s.handleNewAlertSubmit)))
	mux.HandleFunc("GET /config/report/{name}", enforcePrivateIP(s.requireLogin(s.handleReportSettings)))
	mux.HandleFunc("POST /config/report/{name}", enforcePrivateIP(s.requireLogin(s.handleReportSettingsSubmit)))
	mux.HandleFunc("GET /config/notification/{id}", enforcePrivateIP(s.requireLogin(s.handleNotification)))
	mux.HandleFunc("POST /config/notification/{id}", enforcePrivateIP(s.requireLogin(s.handleNotificationSubmit)))
	mux.HandleFunc("POST /config/notification/{id}/delete", enforcePrivateIP(s.requireLogin(s.handleDeleteNotification)))
	mux.HandleFunc("GET /config/notification/new", enforcePrivateIP(s.requireLogin(s.handleNewNotification)))
	mux.HandleFunc("POST /config/notification/new", enforcePrivateIP(s.requireLogin(s.handleNewNotificationSubmit)))
	mux.HandleFunc("POST /config/notification/test", enforcePrivateIP(s.requireLogin(s.handleTestNotification)))
	mux.HandleFunc("GET /live", enforcePrivateIP(s.requireLogin(handleLiveIndex)))
	mux.HandleFunc("GET /live-ws", s.requireLogin(websocket.Server{Handler: s.handleWebSocket, Handshake: checkOrigin}.ServeHTTP))
	mux.HandleFunc("GET /webfeed", enforcePrivateIP(s.requireLogin(disableCache(s.handleHTML))))
	mux.HandleFunc("GET /reports", enforcePrivateIP(s.requireLogin(http.RedirectHandler("/reports/daily", http.StatusSeeOther).ServeHTTP)))
	mux.HandleFunc("GET /reports/{type}", enforcePrivateIP(s.requireLogin(handleReports(rpt))))
	mux.HandleFunc("GET /reports/alerts", enforcePrivateIP(s.requireLogin(handleAlerts(rpt))))
	mux.HandleFunc("GET /reports/rss", enforcePrivateIP(s.requireLogin(s.handleAtomURLs)))
	mux.HandleFunc("GET /reports/{type}/{id}", enforcePrivateIP(s.requireLogin(handleReport(rpt))))
	mux.HandleFunc("GET /logs", enforcePrivateIP(s.requireLogin(handleLogsMain)))
	mux.HandleFunc("GET /logs/console", enforcePrivateIP(s.requireLogin(handleLogConsole)))
	mux.HandleFunc("GET /logs/feed", enforcePrivateIP(s.requireLogin(s.handleLogFeed)))
	mux.HandleFunc("GET /logs/{logtype}", enforcePrivateIP(s.requireLogin(s.handleLogs)))
	mux.HandleFunc("GET /logs/{logtype}/{subtype}", enforcePrivateIP(s.requireLogin(s.handleLogs)))
	// Threatfeed.
	mux.HandleFunc("GET /plain", s.enforceFeedAccess(disableCache(s.handlePlain)))
	mux.HandleFunc("GET /text", s.enforceFeedAccess(disableCache(s.handlePlain)))
	mux.HandleFunc("GET /csv", s.enforceFeedAccess(disableCache(s.handleCSV)))
	mux.HandleFunc("GET /json", s.enforceFeedAccess(disableCache(s.handleJSON)))
	mux.HandleFunc("GET /stix", s.enforceFeedAccess(disableCache(s.handleSTIX)))
	// TAXII.
	mux.HandleFunc("GET /taxii2/", s.enforceFeedAccess(handleNotFound))
	mux.HandleFunc("POST /taxii2/", s.enforceFeedAccess(handleNotFound))
	mux.HandleFunc("DELETE /taxii2/", s.enforceFeedAccess(handleNotFound))
	mux.HandleFunc("GET /taxii2/{$}", s.enforceFeedAccess(handleTAXIIDiscovery))
	mux.HandleFunc("GET /taxii2/api/{$}", s.enforceFeedAccess(handleTAXIIRoot))
	mux.HandleFunc("GET /taxii2/api/collections/{$}", s.enforceFeedAccess(handleTAXIICollections))
	mux.HandleFunc("GET /taxii2/api/collections/{id}/{$}", s.enforceFeedAccess(handleTAXIICollections))
	mux.HandleFunc("GET /taxii2/api/collections/{id}/objects/{$}", s.enforceFeedAccess(disableCache(s.handleTAXIIObjects)))
	// Atom reports.
	mux.HandleFunc("GET /reports/daily.xml", s.enforceAtomAccess(s.requireAtom(rpt.ServeAtom)))
	mux.HandleFunc("GET /reports/weekly.xml", s.enforceAtomAccess(s.requireAtom(rpt.ServeAtom)))
	mux.HandleFunc("GET /reports/hourly.xml", s.enforceAtomAccess(s.requireAtom(rpt.ServeAtom)))
	mux.HandleFunc("GET /reports/alerts.xml", s.enforceAtomAccess(s.requireAtom(rpt.ServeAtom)))

	// Reject forms submitted from other websites.
	return http.NewCrossOriginProtection().Handler(mux)
}

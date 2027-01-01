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

	go notifier.StartReminders()

	// Handle WebSocket clients in the web UI (/live).
	go broadcastLogsToClients(monitor.Channel)

	// Load the web UI password.
	pw := newAuth(filepath.Join(filepath.Dir(c.FilePath), authFileName))
	if pw.loadErr != nil {
		console.Error(console.Feed, "Couldn't load the web UI password: %v", pw.loadErr)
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
	mux.HandleFunc("GET /", s.enforceWebAccess(handleNotFound))
	mux.HandleFunc("GET /css/style.css", s.enforceWebAccess(serveFile("css/style.css")))
	mux.HandleFunc("GET /favicon.svg", s.enforceWebAccess(serveFile("favicon.svg")))
	mux.HandleFunc("GET /setup", s.enforceWebAccess(s.handleSetup))
	mux.HandleFunc("POST /setup", s.enforceWebAccess(s.handleSetupSubmit))
	mux.HandleFunc("GET /login", s.enforceWebAccess(s.handleLogin))
	mux.HandleFunc("POST /login", s.enforceWebAccess(s.handleLoginSubmit))
	mux.HandleFunc("POST /logout", s.enforceWebAccess(s.handleLogout))
	// Web UI.
	mux.HandleFunc("GET /{$}", s.enforceWebAccess(s.requireLogin(s.handleHome)))
	mux.HandleFunc("GET /docs", s.enforceWebAccess(s.requireLogin(s.handleDocs)))
	mux.HandleFunc("GET /config", s.enforceWebAccess(s.requireLogin(s.handleConfig)))
	mux.HandleFunc("GET /config/exclude-list", s.enforceWebAccess(s.requireLogin(s.handleExcludeList)))
	mux.HandleFunc("POST /config/exclude-list", s.enforceWebAccess(s.requireLogin(s.handleExcludeListSubmit)))
	mux.HandleFunc("GET /config/threatfeed", s.enforceWebAccess(s.requireLogin(s.handleThreatFeed)))
	mux.HandleFunc("POST /config/threatfeed", s.enforceWebAccess(s.requireLogin(s.handleThreatFeedSubmit)))
	mux.HandleFunc("GET /config/password", s.enforceWebAccess(s.requireLogin(s.handlePassword)))
	mux.HandleFunc("POST /config/password", s.enforceWebAccess(s.requireLogin(s.handlePasswordSubmit)))
	mux.HandleFunc("GET /config/honeypot/{port}", s.enforceWebAccess(s.requireLogin(s.handleHoneypot)))
	mux.HandleFunc("POST /config/honeypot/{port}", s.enforceWebAccess(s.requireLogin(s.handleHoneypotSubmit)))
	mux.HandleFunc("POST /config/honeypot/{port}/delete", s.enforceWebAccess(s.requireLogin(s.handleDeleteHoneypot)))
	mux.HandleFunc("GET /config/honeypot/new", s.enforceWebAccess(s.requireLogin(s.handleNewHoneypot)))
	mux.HandleFunc("POST /config/honeypot/new", s.enforceWebAccess(s.requireLogin(s.handleNewHoneypotSubmit)))
	mux.HandleFunc("GET /config/rss", s.enforceWebAccess(s.requireLogin(s.handleAtom)))
	mux.HandleFunc("POST /config/rss", s.enforceWebAccess(s.requireLogin(s.handleAtomSubmit)))
	mux.HandleFunc("GET /config/alert/{id}", s.enforceWebAccess(s.requireLogin(s.handleAlert)))
	mux.HandleFunc("POST /config/alert/{id}", s.enforceWebAccess(s.requireLogin(s.handleAlertSubmit)))
	mux.HandleFunc("POST /config/alert/{id}/delete", s.enforceWebAccess(s.requireLogin(s.handleDeleteAlert)))
	mux.HandleFunc("GET /config/alert/new", s.enforceWebAccess(s.requireLogin(s.handleNewAlert)))
	mux.HandleFunc("POST /config/alert/new", s.enforceWebAccess(s.requireLogin(s.handleNewAlertSubmit)))
	mux.HandleFunc("GET /config/report/{name}", s.enforceWebAccess(s.requireLogin(s.handleReportSettings)))
	mux.HandleFunc("POST /config/report/{name}", s.enforceWebAccess(s.requireLogin(s.handleReportSettingsSubmit)))
	mux.HandleFunc("GET /config/notification/{id}", s.enforceWebAccess(s.requireLogin(s.handleNotification)))
	mux.HandleFunc("POST /config/notification/{id}", s.enforceWebAccess(s.requireLogin(s.handleNotificationSubmit)))
	mux.HandleFunc("POST /config/notification/{id}/delete", s.enforceWebAccess(s.requireLogin(s.handleDeleteNotification)))
	mux.HandleFunc("GET /config/notification/new", s.enforceWebAccess(s.requireLogin(s.handleNewNotification)))
	mux.HandleFunc("POST /config/notification/new", s.enforceWebAccess(s.requireLogin(s.handleNewNotificationSubmit)))
	mux.HandleFunc("POST /config/notification/test", s.enforceWebAccess(s.requireLogin(s.handleTestNotification)))
	mux.HandleFunc("GET /live", s.enforceWebAccess(s.requireLogin(handleLiveIndex)))
	mux.HandleFunc("GET /live-ws", s.enforceWebAccess(s.requireLogin(websocket.Server{Handler: s.handleWebSocket, Handshake: checkOrigin}.ServeHTTP)))
	mux.HandleFunc("GET /webfeed", s.enforceWebAccess(s.requireLogin(disableCache(s.handleHTML))))
	mux.HandleFunc("GET /reports", s.enforceWebAccess(s.requireLogin(http.RedirectHandler("/reports/daily", http.StatusSeeOther).ServeHTTP)))
	mux.HandleFunc("GET /reports/{type}", s.enforceWebAccess(s.requireLogin(handleReports(rpt))))
	mux.HandleFunc("GET /reports/alerts", s.enforceWebAccess(s.requireLogin(handleAlerts(rpt))))
	mux.HandleFunc("GET /reports/rss", s.enforceWebAccess(s.requireLogin(s.handleAtomURLs)))
	mux.HandleFunc("GET /reports/{type}/{id}", s.enforceWebAccess(s.requireLogin(handleReport(rpt))))
	mux.HandleFunc("GET /logs", s.enforceWebAccess(s.requireLogin(handleLogsMain)))
	mux.HandleFunc("GET /logs/console", s.enforceWebAccess(s.requireLogin(handleLogConsole)))
	mux.HandleFunc("GET /logs/feed", s.enforceWebAccess(s.requireLogin(s.handleLogFeed)))
	mux.HandleFunc("GET /logs/{logtype}", s.enforceWebAccess(s.requireLogin(s.handleLogs)))
	mux.HandleFunc("GET /logs/{logtype}/{subtype}", s.enforceWebAccess(s.requireLogin(s.handleLogs)))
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

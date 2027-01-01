package httpserver

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/r-smith/deceptifeed/internal/certutil"
	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/connlimit"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/eventdata"
	"github.com/r-smith/deceptifeed/internal/letsencrypt"
	"github.com/r-smith/deceptifeed/internal/proxyproto"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// maxHeaderBytes limits the size of a request's URL and headers. This limits how
// much memory a request can use.
const maxHeaderBytes = 32 * 1024

// responseMode represents the HTTP response behavior for the honeypot.
// Depending on the configuration, the honeypot can serve a built-in default
// response, serve a specific file, or serve files from a specified directory.
type responseMode int

const (
	modeDefault   responseMode = iota // Serve the built-in default response.
	modeFile                          // Serve a specific file.
	modeDirectory                     // Serve files from a specified directory.
)

// responseConfig defines how the honeypot serves HTTP responses. It includes
// the response mode (default, file, or directory) and, for directory mode, an
// http.FileServer and file descriptor to the directory.
type responseConfig struct {
	mode      responseMode
	fsRoot    *os.Root
	fsHandler http.Handler
}

// close releases the directory opened for serving files, if there is one.
func (r *responseConfig) close() {
	if r.fsRoot != nil {
		_ = r.fsRoot.Close()
	}
}

// determineConfig reads the given configuration and returns a responseConfig,
// selecting the honeypot's response mode based on whether the HomePagePath
// setting is empty, a file, or a directory.
func determineConfig(srv *config.Server) *responseConfig {
	if srv.HomePagePath == "" {
		return &responseConfig{mode: modeDefault}
	}

	info, err := os.Stat(srv.HomePagePath)
	if err != nil {
		return &responseConfig{mode: modeDefault}
	}

	if info.IsDir() {
		root, err := os.OpenRoot(srv.HomePagePath)
		if err != nil {
			return &responseConfig{mode: modeDefault}
		}
		return &responseConfig{
			mode:      modeDirectory,
			fsRoot:    root,
			fsHandler: withCustomError(http.FileServerFS(noDirectoryFS{root.FS()}), srv),
		}
	}

	return &responseConfig{
		mode: modeFile,
	}
}

// Start initializes and starts an HTTP or HTTPS honeypot server. It logs all
// request details and updates the threatfeed as needed. If a filesystem path
// is specified in the configuration, the honeypot serves static content from
// the path.
//
// Start returns once the honeypot is listening. Close the returned io.Closer to
// stop accepting new connections. Open connections are left to finish.
func Start(srv *config.Server, feed *threatfeed.DB) (io.Closer, error) {
	response := determineConfig(srv)
	h, err := listen(srv, response, feed)
	if err != nil {
		response.close()
		return nil, err
	}
	return h, nil
}

// honeypot is a running HTTP or HTTPS honeypot.
type honeypot struct {
	server   *http.Server
	listener net.Listener
	response *responseConfig
	cert     *letsencrypt.Cert // Only set if there's a domain.
}

// Close stops the honeypot from accepting new connections. Open connections can
// finish their current request.
func (h *honeypot) Close() error {
	err := h.listener.Close()
	if h.cert != nil {
		h.cert.Close()
	}

	// Close idle connections now, and the rest after their current request.
	h.server.SetKeepAlivesEnabled(false)

	// Clean up anything still open after the session timeout.
	time.AfterFunc(h.server.ReadTimeout, func() {
		_ = h.server.Shutdown(context.Background())
		h.response.close()
	})

	return err
}

// listen configures the HTTP or HTTPS server and begins serving clients in the
// background.
func listen(srv *config.Server, response *responseConfig, feed *threatfeed.DB) (*honeypot, error) {
	// noRequest has the open connections that haven't sent a request. It's only
	// used if the client's IP comes from a header, since each request is treated
	// as a connection.
	var noRequest sync.Map
	useHeader := srv.SourceIPHeader != ""

	s := &http.Server{
		Addr:              net.JoinHostPort("", strconv.Itoa(int(srv.Port))),
		Handler:           handleRequest(srv, response, feed, &noRequest),
		ErrorLog:          log.New(io.Discard, "", log.LstdFlags),
		ReadTimeout:       time.Duration(srv.SessionTimeout) * time.Second,
		WriteTimeout:      time.Duration(srv.SessionTimeout) * time.Second * 2,
		ReadHeaderTimeout: 0, // Falls back to ReadTimeout
		IdleTimeout:       0, // Falls back to ReadTimeout
		MaxHeaderBytes:    maxHeaderBytes,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, "conn", c)
		},
		ConnState: func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				if useHeader {
					noRequest.Store(c, nil)
				}
				go handleConnection(c, srv, feed)
			case http.StateClosed:
				if _, ok := noRequest.LoadAndDelete(c); ok && !letsencrypt.IsChecking() {
					evt := eventdata.FromConn(c)
					reportConnection(&evt, srv, feed)
				}
			}
		},

		// Send every request to the handler, including "OPTIONS *".
		DisableGeneralOptionsHandler: true,
	}

	// Setup certificates if using HTTPS.
	if srv.Type == config.HTTPS {
		if err := configureTLS(s, srv); err != nil {
			return nil, err
		}
	}

	// Start the listener.
	l, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return nil, err
	}
	l = connlimit.New(l, console.HTTP)

	// Wrap the listener if Proxy Protocol is enabled.
	if srv.UseProxyProtocol {
		l = &proxyproto.Listener{Listener: l, IsTrusted: srv.TrustsProxy}
	}
	console.Info(console.HTTP, "Honeypot running on port %d", srv.Port)

	h := &honeypot{server: s, listener: l, response: response}
	if srv.Type == config.HTTPS {
		if srv.Domain != "" {
			h.cert = letsencrypt.Start(srv.Domain, filepath.Dir(srv.CertPath), srv.ACMEURL)
		}
		letsencrypt.SetupTLS(s.TLSConfig, h.cert)
	}
	go serve(s, l, srv)
	return h, nil
}

// serve accepts incoming connections until the listener is closed.
func serve(s *http.Server, l net.Listener, srv *config.Server) {
	var err error
	if srv.Type == config.HTTPS {
		err = s.ServeTLS(l, "", "")
	} else {
		err = s.Serve(l)
	}
	if !errors.Is(err, net.ErrClosed) {
		console.Error(console.HTTP, "Honeypot stopped on port %d: %v", srv.Port, err)
	}
}

// configureTLS prepares the server's TLS configuration. It loads the provided
// certificate and key. A self-signed certificate is generated if the files are
// missing or paths are empty.
func configureTLS(s *http.Server, srv *config.Server) error {
	cert, status, err := certutil.GetCertificate(srv.CertPath, srv.KeyPath)

	if status == certutil.Generated {
		console.Info(console.HTTP, "Created a self-signed certificate")
	}

	if err != nil {
		if _, ok := errors.AsType[*certutil.SaveError](err); ok {
			// If failed to save, print a warning and continue.
			console.Warning(console.HTTP, "Couldn't save the certificate, so a new one will be created on the next start: %v", err)
		} else {
			return err
		}
	} else if status == certutil.Generated && srv.CertPath != "" && srv.KeyPath != "" {
		console.Info(console.HTTP, "Certificate saved to '%s'", srv.CertPath)
		console.Info(console.HTTP, "Private key saved to '%s'", srv.KeyPath)
	}

	s.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	return nil
}

// handleRequest processes incoming HTTP and HTTPS client requests. It logs the
// details of each request, updates the threatfeed, and serves responses based
// on the honeypot configuration. The connection is removed from noRequest.
func handleRequest(srv *config.Server, response *responseConfig, feed *threatfeed.DB, noRequest *sync.Map) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Record the connection details.
		evt := eventdata.Connection{}
		if c, ok := r.Context().Value("conn").(net.Conn); ok {
			evt = eventdata.FromConn(c)
			noRequest.Delete(c)
		}

		// Respond to Let's Encrypt if it's checking a domain. It doesn't matter
		// which honeypot the domain is for. The request isn't logged or reported.
		if answer, ok := letsencrypt.ChallengeAnswer(r.URL.Path); ok {
			_, _ = io.WriteString(w, answer)
			return
		}

		// If configured to use a proxy header, extract the client IP and
		// record proxy information.
		if srv.SourceIPHeader != "" {
			// If the header is missing, invalid, not from a trusted proxy,
			// contains multiple IPs, or if there are multiple headers with the
			// same name, parsing will fail, and SourceIP will contain the IP that
			// connected to the honeypot.
			evt.ProxyIP = evt.SourceIP
			header := r.Header[srv.SourceIPHeader]
			switch {
			case len(header) == 0:
				evt.ProxyError = "missing header " + srv.SourceIPHeader
			case !srv.TrustsProxy(evt.ProxyIP):
				evt.ProxyError = "header " + srv.SourceIPHeader + " from an IP that isn't a proxy"
				evt.IsNotTrusted = true
			case len(header) == 1:
				// Accept a single IP address without a zone.
				v := strings.TrimSpace(header[0])
				if ip, err := netip.ParseAddr(v); err != nil || ip.Zone() != "" {
					if strings.Contains(v, ",") {
						evt.ProxyError = "multiple values in header " + srv.SourceIPHeader
					} else {
						evt.ProxyError = "invalid IP in header " + srv.SourceIPHeader
					}
				} else {
					evt.ProxyParsed = true
					evt.SourceIP = ip.Unmap()
				}
			default:
				evt.ProxyError = "multiple instances of header " + srv.SourceIPHeader
			}

			// The connection was from the proxy, so report it here instead, using
			// the client's IP.
			reportConnection(&evt, srv, feed)
		}

		// Record the HTTP request information.
		eventDetails := []any{
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("query", r.URL.RawQuery),
			slog.String("user_agent", r.UserAgent()),
			slog.String("protocol", r.Proto),
			slog.String("host", r.Host),
			slog.Any("headers", flattenHeaders(r.Header)),
		}

		// If the request includes a "basic" Authorization header, decode and
		// record the credentials.
		username, password, hasLogin := r.BasicAuth()
		if hasLogin {
			eventDetails = append(eventDetails,
				slog.Group("basic_auth",
					slog.String("username", username),
					slog.String("password", password),
				),
			)
		}

		// Report and log the interaction.
		reported := false
		if shouldUpdateThreatFeed(srv, r) && evt.CanReport(srv) {
			reported = feed.Update(evt.SourceIP)
		}
		feed.CheckAlerts(threatfeed.HTTPRequest{
			IP:       evt.SourceIP,
			Port:     evt.ServerPort,
			Type:     srv.Type,
			Method:   r.Method,
			Path:     r.URL.Path,
			Query:    r.URL.RawQuery,
			Host:     r.Host,
			Header:   r.Header,
			Username: username,
			Password: password,
			HasLogin: hasLogin,
		})
		if srv.LogInteractions {
			logData := append(evt.LogAttrs(srv, reported), slog.Group("event_details", eventDetails...))
			srv.Logger.LogAttrs(context.Background(), slog.LevelInfo, "http", logData...)

			console.Debug(console.HTTP, "%s → %s %q", evt.SourceIP, r.Method, r.URL.RequestURI())
		}

		// Apply custom headers from the configuration to the HTTP response.
		for header, value := range srv.CustomHeaders {
			w.Header().Set(header, value)
		}

		// Serve a response based on the honeypot configuration.
		switch response.mode {
		case modeDefault:
			// Serve a 401 with the WWW-Authenticate header set. This results
			// in a login prompt when visiting in a browser.
			if r.URL.Path == "/" || r.URL.Path == "/index.html" {
				// Use direct map assignment to keep "WWW" casing.
				w.Header()["WWW-Authenticate"] = []string{"Basic"}
				w.WriteHeader(http.StatusUnauthorized)
			} else {
				serveErrorPage(w, srv)
			}
		case modeFile:
			// Serve a single file.
			if r.URL.Path == "/" || r.URL.Path == "/index.html" {
				http.ServeFile(w, r, srv.HomePagePath)
			} else {
				serveErrorPage(w, srv)
			}
		case modeDirectory:
			// Serve files from a directory.
			response.fsHandler.ServeHTTP(w, r)
		}
	}
}

// handleConnection logs and reports client connections to the server.
func handleConnection(c net.Conn, srv *config.Server, feed *threatfeed.DB) {
	evt := eventdata.FromConn(c)

	// Report and log the connection. While Let's Encrypt is validating a domain,
	// only log it. If the client's IP comes from a header, it's reported later.
	reported := false
	if srv.SourceIPHeader == "" && !letsencrypt.IsChecking() {
		reported = reportConnection(&evt, srv, feed)
	}
	if srv.LogConnections {
		srv.Logger.LogAttrs(context.Background(), slog.LevelInfo, "connection", evt.LogAttrs(srv, reported)...)
		console.Debug(console.HTTP, "%s connected to port %d", evt.SourceIP, evt.ServerPort)
	}
}

// reportConnection checks a connection for alerts, and reports it to the
// threatfeed if that's turned on. It returns whether the threatfeed was updated.
func reportConnection(evt *eventdata.Connection, srv *config.Server, feed *threatfeed.DB) bool {
	feed.CheckAlerts(threatfeed.Connection{IP: evt.SourceIP, Port: evt.ServerPort, Type: srv.Type})
	return srv.ReportConnections && evt.CanReport(srv) && feed.Update(evt.SourceIP)
}

// serveErrorPage serves an error HTTP response code and optional html page.
func serveErrorPage(w http.ResponseWriter, srv *config.Server) {
	code := srv.ErrorCode
	if code == 0 {
		code = config.DefaultHTTPErrorCode
	}

	// If the status code is set to 401, insert a basic auth header.
	if code == http.StatusUnauthorized {
		// Use direct map assignment to keep "WWW" casing.
		w.Header()["WWW-Authenticate"] = []string{"Basic"}
	}

	// If there's no custom HTML file, or it can't be read, just send the status
	// code.
	page, err := os.ReadFile(srv.ErrorPagePath)
	if err != nil {
		w.WriteHeader(code)
		return
	}

	// Serve custom HTML file with content type and status code set.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(page)
}

// shouldUpdateThreatFeed determines if the threatfeed should be updated based
// on the server's configured rules.
func shouldUpdateThreatFeed(srv *config.Server, r *http.Request) bool {
	// Return false if `reportInteractions` is disabled, or if the request
	// matches an `exclude` rule.
	if !srv.ReportInteractions || checkRuleMatches(srv.Rules.Exclude, r) {
		return false
	}

	// Return true if no `include` rules are defined. Otherwise, return whether
	// the request matches any of the `include` rules.
	return len(srv.Rules.Include) == 0 || checkRuleMatches(srv.Rules.Include, r)
}

// checkRuleMatches checks if a request matches any of the specified rules.
func checkRuleMatches(rules []config.Rule, r *http.Request) bool {
	match := false
	for _, rule := range rules {
		// Note the title case. Target strings are pre-processed using
		// http.CanonicalHeaderKey during startup.
		switch rule.Target {
		case "Path":
			match = rule.Re.MatchString(r.URL.Path)
		case "Query":
			match = rule.Re.MatchString(r.URL.RawQuery)
		case "Method":
			match = rule.Re.MatchString(r.Method)
		case "Host":
			match = rule.Re.MatchString(r.Host)
		case "User-Agent":
			match = rule.Re.MatchString(r.UserAgent())
		default:
			if slices.ContainsFunc(r.Header[rule.Target], rule.Re.MatchString) {
				match = true
			}
		}

		if rule.Negate {
			match = !match
		}
		if match {
			return true
		}
	}
	return false
}

// flattenHeaders converts HTTP headers from an http.Request from the format of
// map[string][]string to map[string]string. This results in a cleaner format
// for logging, where each header's values are represented as a single string
// instead of a slice. When a header contains multiple values, they are
// combined into a single string, separated by commas. Additionally, header
// names are converted to lowercase.
func flattenHeaders(headers map[string][]string) map[string]string {
	newHeaders := make(map[string]string, len(headers))
	for header, values := range headers {
		if len(values) == 1 {
			newHeaders[strings.ToLower(header)] = values[0]
		} else {
			newHeaders[strings.ToLower(header)] = "[" + strings.Join(values, ", ") + "]"
		}
	}
	// Delete the User-Agent header, as it is managed separately.
	delete(newHeaders, "user-agent")
	return newHeaders
}

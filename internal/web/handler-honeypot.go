package web

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/letsencrypt"
)

// honeypotPage holds the data for the honeypot settings template.
type honeypotPage struct {
	NavData string
	Error   string

	// URL is where the form is submitted. For an existing honeypot, it has the
	// port number before any changes.
	URL   string
	IsNew bool

	// S holds the settings shown in the form.
	S config.Server

	// CertType is the selected type of certificate for an HTTPS honeypot. Cert is
	// only set if it's getting one from Let's Encrypt.
	CertType string
	Cert     *letsencrypt.Status

	// Proxy is the selected way to get the source IP if the honeypot is behind a
	// proxy. ProxyIPs has one IP or network per line.
	UseProxy bool
	Proxy    string
	ProxyIPs string

	// RuleGroups holds the include and exclude rules shown in the form.
	RuleGroups []ruleGroup

	// CreatedFiles has the paths of the key and certificate that were created
	// automatically, one per line. It's empty if they don't exist yet.
	CreatedFiles string

	// These are shown for settings that aren't set.
	DefaultLogPath   string
	DefaultBanner    string
	DefaultTimeout   int
	DefaultErrorCode int
}

// These are the types of certificates in the form.
const (
	certSelfSigned  = "self-signed"
	certLetsEncrypt = "lets-encrypt"
	certFiles       = "files"
)

// certType returns the type of certificate that a honeypot uses.
func certType(srv *config.Server) string {
	switch {
	case srv.Domain != "":
		return certLetsEncrypt
	case srv.CertPath != "" || srv.KeyPath != "":
		return certFiles
	default:
		return certSelfSigned
	}
}

// These are the ways to get the source IP from a proxy in the form. Only HTTP
// honeypots can use a header.
const (
	proxyHeader   = "header"
	proxyProtocol = "protocol"
)

// ruleGroup is a list of rules in the form.
type ruleGroup struct {
	Hint  string
	Rows  []ruleRow
	Blank ruleRow // Used when adding a rule.
}

// ruleRow is a rule in the form. Kind is the start of its field names.
type ruleRow struct {
	Kind string
	config.Rule
}

// newRuleGroup returns the rules for the form.
func newRuleGroup(kind string, hint string, rules []config.Rule) ruleGroup {
	group := ruleGroup{Hint: hint, Blank: ruleRow{Kind: kind}}
	for _, rule := range rules {
		group.Rows = append(group.Rows, ruleRow{kind, rule})
	}
	return group
}

// errHoneypotNotFound is returned when there's no honeypot on the given port.
var errHoneypotNotFound = errors.New("honeypot not found")

// findHoneypot returns the honeypot with the given port number.
func findHoneypot(cfg *config.Config, port string) (*config.Server, error) {
	i := slices.IndexFunc(cfg.Servers, func(srv config.Server) bool {
		return strconv.Itoa(int(srv.Port)) == port
	})
	if i < 0 {
		return nil, errHoneypotNotFound
	}
	return &cfg.Servers[i], nil
}

// handleHoneypot serves the page for changing a honeypot's settings.
func (s *webServer) handleHoneypot(w http.ResponseWriter, r *http.Request) {
	cfg, err := config.Read(s.cfg.Load().FilePath)
	if err != nil {
		http.Error(w, fmt.Sprintf("Couldn't read the configuration file: %v", err), http.StatusInternalServerError)
		return
	}
	srv, err := findHoneypot(cfg, r.PathValue("port"))
	if err != nil {
		handleNotFound(w, r)
		return
	}
	s.showHoneypot(w, r, *srv, nil)
}

// handleHoneypotSubmit handles the submitted form for changing a honeypot.
func (s *webServer) handleHoneypotSubmit(w http.ResponseWriter, r *http.Request) {
	s.saveHoneypot(w, r, func(cfg *config.Config) (*config.Server, error) {
		return findHoneypot(cfg, r.PathValue("port"))
	})
}

// handleNewHoneypot serves the page for adding a honeypot.
func (s *webServer) handleNewHoneypot(w http.ResponseWriter, r *http.Request) {
	serverType, err := config.ParseServerType(r.URL.Query().Get("type"))
	if err != nil {
		handleNotFound(w, r)
		return
	}
	s.showHoneypot(w, r, config.NewServer(serverType), nil)
}

// handleNewHoneypotSubmit handles the submitted form for adding a honeypot.
func (s *webServer) handleNewHoneypotSubmit(w http.ResponseWriter, r *http.Request) {
	serverType, err := config.ParseServerType(r.URL.Query().Get("type"))
	if err != nil {
		handleNotFound(w, r)
		return
	}
	s.saveHoneypot(w, r, func(cfg *config.Config) (*config.Server, error) {
		cfg.Servers = append(cfg.Servers, config.NewServer(serverType))
		return &cfg.Servers[len(cfg.Servers)-1], nil
	})
}

// handleDeleteHoneypot deletes a honeypot and returns to the Config page.
func (s *webServer) handleDeleteHoneypot(w http.ResponseWriter, r *http.Request) {
	var deleted config.Server

	err := s.changeConfig(r, func(cfg *config.Config) error {
		srv, err := findHoneypot(cfg, r.PathValue("port"))
		if err != nil {
			return err
		}
		deleted = *srv
		cfg.Servers = slices.DeleteFunc(cfg.Servers, func(other config.Server) bool {
			return other.Port == deleted.Port
		})
		return nil
	})
	if errors.Is(err, errHoneypotNotFound) {
		handleNotFound(w, r)
		return
	}
	if err != nil {
		s.showHoneypot(w, r, deleted, err)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// saveHoneypot saves the submitted form to the honeypot returned by find and
// applies the changes. It returns to the Config page, or shows the form again
// with an error.
func (s *webServer) saveHoneypot(w http.ResponseWriter, r *http.Request, find func(*config.Config) (*config.Server, error)) {
	var submitted config.Server

	err := s.changeConfig(r, func(cfg *config.Config) error {
		srv, err := find(cfg)
		if err != nil {
			return err
		}
		oldPort := srv.Port
		err = parseHoneypot(r, srv)
		submitted = *srv
		if err != nil {
			return err
		}
		if err := checkPort(cfg, srv); err != nil {
			return err
		}
		cfg.ChangeHoneypotPort(oldPort, srv.Port)
		return nil
	})
	if errors.Is(err, errHoneypotNotFound) {
		handleNotFound(w, r)
		return
	}
	if err != nil {
		s.showHoneypot(w, r, submitted, err)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// showHoneypot displays the form with the given settings. If formErr is set,
// it's shown above the form.
func (s *webServer) showHoneypot(w http.ResponseWriter, r *http.Request, srv config.Server, formErr error) {
	d := honeypotPage{
		NavData:          "config",
		URL:              "/config/honeypot/" + r.PathValue("port"),
		S:                srv,
		UseProxy:         srv.UseProxyProtocol || srv.SourceIPHeader != "",
		Proxy:            proxyProtocol,
		ProxyIPs:         formatNetworks(srv.ProxyIPs),
		CreatedFiles:     createdFiles(s.cfg.Load(), &srv),
		DefaultLogPath:   s.cfg.Load().LogPath,
		DefaultBanner:    config.DefaultBannerSSH,
		DefaultTimeout:   config.DefaultSessionTimeout,
		DefaultErrorCode: config.DefaultHTTPErrorCode,
	}
	if r.PathValue("port") == "" {
		d.URL = "/config/honeypot/new?type=" + srv.Type.String()
		d.IsNew = true
	}
	if srv.Type == config.HTTP || srv.Type == config.HTTPS {
		d.DefaultTimeout = config.DefaultSessionTimeoutHTTP
		if !srv.UseProxyProtocol {
			d.Proxy = proxyHeader
		}
		d.RuleGroups = []ruleGroup{
			newRuleGroup("include", "Only report interactions that match at least one of these. With no rules, everything is reported.", srv.Rules.Include),
			newRuleGroup("exclude", "Never report interactions that match any of these.", srv.Rules.Exclude),
		}
	}

	// Show line breaks as \n, since these are one-line fields.
	lineBreaks := strings.NewReplacer("\r\n", `\n`, "\n", `\n`)
	d.S.Banner = lineBreaks.Replace(srv.Banner)
	for i := range d.S.Prompts {
		d.S.Prompts[i].Text = lineBreaks.Replace(d.S.Prompts[i].Text)
	}

	if srv.Type == config.HTTPS {
		d.CertType = certType(&srv)
		if formErr != nil {
			d.CertType = r.PostFormValue("certType")
		} else if srv.Domain != "" && srv.Enabled && s.honeypots.Failed()[srv.Port] == nil {
			status := letsencrypt.GetStatus(srv.Domain)
			d.Cert = &status
		}
	}

	if formErr != nil {
		d.UseProxy = r.PostFormValue("useProxy") != ""
		d.Proxy = r.PostFormValue("proxy")
		d.ProxyIPs = r.PostFormValue("proxyIPs")
		d.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "honeypot.html", d)
}

// createdFiles returns the paths of the key and certificate that were created
// automatically for a honeypot, one per line. It returns an empty string if
// they don't exist.
func createdFiles(cfg *config.Config, srv *config.Server) string {
	dir := filepath.Dir(cfg.FilePath)
	files := filepath.Join(dir, srv.DefaultKeyPath())
	if _, err := os.Stat(files); err != nil {
		return ""
	}
	if srv.Type == config.HTTPS {
		files = filepath.Join(dir, srv.DefaultCertPath()) + "\n" + files
	}
	return files
}

// checkPort returns an error if something else uses the honeypot's port.
func checkPort(cfg *config.Config, srv *config.Server) error {
	if srv.Port == cfg.ThreatFeed.Port {
		return formError(fmt.Sprintf("Port %d is used by the threat feed.", srv.Port))
	}
	for i := range cfg.Servers {
		if other := &cfg.Servers[i]; other != srv && other.Port == srv.Port {
			return formError(fmt.Sprintf("Port %d is used by another honeypot.", srv.Port))
		}
	}
	return nil
}

// parseHoneypot updates a honeypot's settings with the submitted form.
func parseHoneypot(r *http.Request, srv *config.Server) error {
	text := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	checked := func(name string) bool { return r.PostFormValue(name) != "" }

	// All honeypots.
	srv.Enabled = checked("enabled")
	srv.LogInteractions = srv.Type == config.UDP || checked("logInteractions")
	srv.LogPath = ""
	if checked("ownLogFile") {
		srv.LogPath = text("logPath")
	}

	// All except UDP.
	if srv.Type != config.UDP {
		srv.LogConnections = checked("logConnections")
		srv.ReportConnections = checked("reportConnections")
		srv.ReportInteractions = checked("reportInteractions")
		srv.UseProxyProtocol = checked("useProxy") && text("proxy") == proxyProtocol
	}

	isHTTP := srv.Type == config.HTTP || srv.Type == config.HTTPS
	if isHTTP {
		srv.Rules.Include = parseRules(r, "include")
		srv.Rules.Exclude = parseRules(r, "exclude")
		srv.SourceIPHeader = ""
		if checked("useProxy") && text("proxy") == proxyHeader {
			srv.SourceIPHeader = text("sourceIpHeader")
		}
		srv.HomePagePath = text("homePagePath")
		srv.ErrorPagePath = text("errorPagePath")
		srv.Headers = nil
		for line := range strings.Lines(r.PostFormValue("headers")) {
			if line = strings.TrimSpace(line); line != "" {
				srv.Headers = append(srv.Headers, line)
			}
		}
	}
	if srv.Type == config.HTTPS {
		srv.CertPath, srv.KeyPath, srv.Domain = "", "", ""
		switch text("certType") {
		case certLetsEncrypt:
			srv.Domain = strings.ToLower(text("domain"))
		case certFiles:
			srv.CertPath = text("certPath")
			srv.KeyPath = text("keyPath")
		}
	}
	if srv.Type == config.SSH {
		srv.KeyPath = ""
		if checked("ownKeyFiles") {
			srv.KeyPath = text("keyPath")
		}
		srv.Banner = text("banner")
	}
	if srv.Type == config.TCP {
		srv.Banner = r.PostFormValue("banner")
		srv.Prompts = parsePrompts(r)
	}

	// Check the values after setting them, so the form keeps what was entered.
	port, err := strconv.ParseUint(text("port"), 10, 16)
	if err != nil || port == 0 {
		return formError("The port must be between 1 and 65535.")
	}
	srv.Port = uint16(port)

	if srv.Type == config.SSH && srv.Banner != "" {
		if software, ok := strings.CutPrefix(srv.Banner, "SSH-2.0-"); !ok || software == "" {
			return formError(`The version string must start with "SSH-2.0-", followed by the software name.`)
		}
	}
	if srv.Type == config.HTTPS {
		if err := checkCertPaths(srv.CertPath, srv.KeyPath); err != nil {
			return err
		}
		if text("certType") == certLetsEncrypt && !config.IsDomain(srv.Domain) {
			return formError(`Enter the full domain name for the certificate, like "honeypot.example.com".`)
		}
	}
	if srv.Type != config.UDP {
		minTimeout := 1
		if srv.Type == config.TCP {
			minTimeout = 0
		}
		srv.SessionTimeout, err = parseNumber(text("sessionTimeout"), minTimeout, 60, -1)
		if err != nil {
			return formError(fmt.Sprintf("The session timeout %v.", err))
		}
		srv.ProxyIPs = nil
		if checked("useProxy") {
			if srv.ProxyIPs, err = parseNetworks(r.PostFormValue("proxyIPs")); err != nil {
				return formError(fmt.Sprintf("Proxy IPs: %v.", err))
			}
		}
	}
	if isHTTP {
		srv.ErrorCode, err = parseNumber(text("errorCode"), 200, 599, 0)
		if err != nil {
			return formError(fmt.Sprintf("The error code %v.", err))
		}
		if checked("useProxy") && text("proxy") == proxyHeader && !config.IsHeaderName(srv.SourceIPHeader) {
			return formError("Enter the name of the header that your proxy puts the source IP in.")
		}
		for _, header := range srv.Headers {
			if name, _, ok := strings.Cut(header, ":"); !ok || strings.TrimSpace(name) == "" {
				return formError(fmt.Sprintf("The header %q must be a name and a value, such as \"Server: nginx\".", header))
			}
		}
		for _, rule := range slices.Concat(srv.Rules.Include, srv.Rules.Exclude) {
			if rule.Target == "" || rule.Pattern == "" {
				return formError("Each rule needs something to check and a pattern.")
			}
			if _, err := regexp.Compile(rule.Pattern); err != nil {
				return formError(fmt.Sprintf("A rule's pattern isn't a valid regular expression: %v", err))
			}
		}
	}
	return nil
}

// parseRules returns the submitted rules of one kind. Blank rows are skipped.
func parseRules(r *http.Request, kind string) []config.Rule {
	targets := r.PostForm[kind+"Target"]
	negates := r.PostForm[kind+"Negate"]
	patterns := r.PostForm[kind+"Pattern"]

	var rules []config.Rule
	for i := range min(len(targets), len(negates), len(patterns)) {
		rule := config.Rule{
			Target:  strings.TrimSpace(targets[i]),
			Negate:  negates[i] == "true",
			Pattern: patterns[i],
		}
		if rule.Target != "" || rule.Pattern != "" {
			rules = append(rules, rule)
		}
	}
	return rules
}

// parsePrompts returns the submitted prompts. Blank rows are skipped.
func parsePrompts(r *http.Request) []config.Prompt {
	texts := r.PostForm["promptText"]
	logs := r.PostForm["promptLog"]

	var prompts []config.Prompt
	for i := range min(len(texts), len(logs)) {
		prompt := config.Prompt{Text: texts[i], Log: strings.TrimSpace(logs[i])}
		if prompt.Text != "" || prompt.Log != "" {
			prompts = append(prompts, prompt)
		}
	}
	return prompts
}

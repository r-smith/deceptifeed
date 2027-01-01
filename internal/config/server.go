package config

import (
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Server defines the settings for honeypot servers.
type Server struct {
	Type               ServerType        `xml:"type,attr"`
	Enabled            bool              `xml:"enabled"`
	Port               uint16            `xml:"port"`
	LogPath            string            `xml:"logPath,omitempty"`
	LogConnections     bool              `xml:"logConnections"`
	LogInteractions    bool              `xml:"logInteractions"`
	ReportConnections  bool              `xml:"reportConnections"`
	ReportInteractions bool              `xml:"reportInteractions"`
	SessionTimeout     int               `xml:"sessionTimeout"`
	UseProxyProtocol   bool              `xml:"useProxyProtocol"`
	SourceIPHeader     string            `xml:"sourceIpHeader,omitempty"`
	ProxyIPs           []Network         `xml:"proxyIP,omitempty"`
	CertPath           string            `xml:"certPath,omitempty"`
	KeyPath            string            `xml:"keyPath,omitempty"`
	Domain             string            `xml:"domain,omitempty"`
	ACMEURL            string            `xml:"acmeUrl,omitempty"`
	HomePagePath       string            `xml:"homePagePath,omitempty"`
	ErrorPagePath      string            `xml:"errorPagePath,omitempty"`
	ErrorCode          int               `xml:"errorCode,omitempty"`
	Headers            []string          `xml:"headers>header"`
	CustomHeaders      map[string]string `xml:"-"`
	Prompts            []Prompt          `xml:"prompts>prompt"`
	Rules              Rules             `xml:"rules"`
	Banner             string            `xml:"banner,omitempty"`
	Logger             *slog.Logger      `xml:"-"`
}

// Rules define the criteria for reporting client IPs to the threatfeed.
type Rules struct {
	Include []Rule `xml:"include,omitempty"`
	Exclude []Rule `xml:"exclude,omitempty"`
}

// IsProxy returns whether an IP is in the list of proxies.
func (s *Server) IsProxy(ip netip.Addr) bool {
	return slices.ContainsFunc(s.ProxyIPs, func(network Network) bool { return network.Contains(ip) })
}

// TrustsProxy returns whether an IP can send the client's IP, using either Proxy
// Protocol or an HTTP header. If there's no list of proxies, any IP can send the
// header, and any private IP can use Proxy Protocol.
func (s *Server) TrustsProxy(ip netip.Addr) bool {
	if len(s.ProxyIPs) > 0 {
		return s.IsProxy(ip)
	}
	return !s.UseProxyProtocol || ip.IsPrivate() || ip.IsLoopback()
}

// DefaultCertPath returns the certificate file used when a path isn't set. It
// includes the port, so each honeypot has its own.
func (s *Server) DefaultCertPath() string {
	return fmt.Sprintf("certs/honeypot-%s-%d.crt", s.Type, s.Port)
}

// DefaultKeyPath returns the private key file used when a path isn't set. It
// includes the port, so each honeypot has its own.
func (s *Server) DefaultKeyPath() string {
	return fmt.Sprintf("certs/honeypot-%s-%d.key", s.Type, s.Port)
}

// domainPattern matches a full domain name, such as "honeypot.example.com".
var domainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// IsDomain returns whether text is a full domain name in lowercase.
func IsDomain(text string) bool {
	return len(text) <= 253 && domainPattern.MatchString(text)
}

// checkDomain returns an error if the settings for getting a certificate from
// Let's Encrypt aren't valid. It also changes the domain to lowercase.
func (s *Server) checkDomain() error {
	if s.Type != HTTPS || s.Domain == "" {
		return nil
	}
	s.Domain = strings.ToLower(s.Domain)
	if !IsDomain(s.Domain) {
		return fmt.Errorf("'%s' isn't a full domain name", s.Domain)
	}
	if s.CertPath != "" || s.KeyPath != "" {
		return errors.New("choose either <domain> or <certPath> and <keyPath>")
	}
	if s.ACMEURL != "" && !strings.HasPrefix(s.ACMEURL, "https://") {
		return errors.New("<acmeUrl> must start with https://")
	}
	return nil
}

// Rule represents a regex pattern.
type Rule struct {
	Target  string         `xml:"target,attr"`
	Pattern string         `xml:",chardata"`
	Negate  bool           `xml:"negate,attr,omitempty"`
	Re      *regexp.Regexp `xml:"-"`
}

// Prompt defines a text prompt used by TCP honeypots. It displays the message,
// waits for client input, and logs the response. If multiple prompts are
// configured, they are displayed sequentially.
type Prompt struct {
	Text string `xml:",chardata"`

	// Log is an optional label used when logging the client's response. When
	// set to "none", the response is not logged.
	Log string `xml:"log,attr,omitempty"`
}

// NewServer returns the starting settings for a new honeypot. Its port still
// needs to be set.
func NewServer(t ServerType) Server {
	s := Server{
		Type:               t,
		Enabled:            true,
		LogInteractions:    true,
		ReportInteractions: t != UDP,
		SessionTimeout:     -1, // Indicates "not set".
	}

	// Don't report clients that only do what a typical visitor would.
	if t == HTTP || t == HTTPS {
		s.Rules.Include = []Rule{
			{Target: "path", Negate: true, Pattern: `(?i)^(/|/index\.html|/favicon\.ico|/robots\.txt|/sitemap\.xml|/\.well-known/\w+\.txt)$`},
			{Target: "query", Pattern: `(?i)(action|conf|dns|file|form|http|id=|json|login|php|q=|url|user|\.\.)`},
			{Target: "authorization", Pattern: `.*`},
			{Target: "method", Negate: true, Pattern: `(?i)^(GET|HEAD|OPTIONS)$`},
			{Target: "user-agent", Pattern: `(?i)(curl|go-http-client|httpclient|java|libwww|nikto|nmap|php|python|wget)`},
			{Target: "user-agent", Pattern: `^$`},
		}
	}
	return s
}

// UnmarshalXML is a custom unmarshaler for the Server struct. It provides
// backwards compatibility for deprecated XML tags.
func (s *Server) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type alias Server

	var aux struct {
		*alias
		Timeout *int  `xml:"sessionTimeout"`
		OldLog  *bool `xml:"logEnabled"`
		OldFeed *bool `xml:"sendToThreatFeed"`
	}
	aux.alias = (*alias)(s)

	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}

	// Capture the timeout value. Use -1 to identify when no value is provided.
	if aux.Timeout != nil {
		s.SessionTimeout = *aux.Timeout
	} else {
		s.SessionTimeout = -1 // Indicates "not set".
	}

	// Use the deprecated XML tags if they're provided.
	if aux.OldLog != nil {
		s.LogInteractions = *aux.OldLog
	}
	if aux.OldFeed != nil {
		s.ReportInteractions = *aux.OldFeed
	}

	return nil
}

// MarshalXML is a custom marshaler for the Server struct. It leaves out the
// session timeout and any lists that aren't set.
func (s Server) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type alias Server
	type headers struct {
		Header []string `xml:"header"`
	}
	type prompts struct {
		Prompt []Prompt `xml:"prompt"`
	}

	aux := struct {
		alias
		Timeout *int     `xml:"sessionTimeout"`
		Headers *headers `xml:"headers"`
		Prompts *prompts `xml:"prompts"`
		Rules   *Rules   `xml:"rules"`
	}{alias: alias(s)}

	if s.SessionTimeout >= 0 {
		aux.Timeout = &s.SessionTimeout
	}
	if len(s.Headers) > 0 {
		aux.Headers = &headers{s.Headers}
	}
	if len(s.Prompts) > 0 {
		aux.Prompts = &prompts{s.Prompts}
	}
	if len(s.Rules.Include) > 0 || len(s.Rules.Exclude) > 0 {
		aux.Rules = &s.Rules
	}

	return e.EncodeElement(aux, start)
}

// compileRules pre-compiles and stores Include and Exclude rules that may
// appear in a honeypot configuration. It also converts rule Targets to
// canonical format ("path" to "Path", "user-agent" to "User-Agent").
func (s *Server) compileRules() error {
	// Include rules.
	for i := range s.Rules.Include {
		rule := &s.Rules.Include[i]

		// Canonicalize `Target`.
		rule.Target = http.CanonicalHeaderKey(rule.Target)

		// Compile.
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return fmt.Errorf("invalid regex pattern: %s", rule.Pattern)
		}
		rule.Re = re
	}

	// Exclude rules.
	for i := range s.Rules.Exclude {
		rule := &s.Rules.Exclude[i]

		// Canonicalize `Target`.
		rule.Target = http.CanonicalHeaderKey(rule.Target)

		// Compile.
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return fmt.Errorf("invalid regex pattern: %s", rule.Pattern)
		}
		rule.Re = re
	}
	return nil
}

// parseHeaders converts the Headers slice (strings in "Key: Value" format)
// into the CustomHeaders map. The Headers slice is used for loading the
// strings from the configuration file, while the resulting CustomHeaders map
// provides efficient access for using the headers in HTTP honeypots.
func (s *Server) parseHeaders() {
	result := make(map[string]string)

	for _, header := range s.Headers {
		kv := strings.SplitN(header, ":", 2)
		if len(kv) == 2 {
			result[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	s.CustomHeaders = result
}

// ServerType identifies the protocol used by a honeypot server. It determines
// how the server listens, responds, and logs activity.
type ServerType int

const (
	HTTP ServerType = iota
	HTTPS
	SSH
	TCP
	UDP
)

// String returns a string representation of ServerType.
func (t ServerType) String() string {
	return [...]string{"http", "https", "ssh", "tcp", "udp"}[t]
}

// UnmarshalXMLAttr unmarshals the XML 'type' attribute from 'server' elements
// into a ServerType.
//
// Example XML snippet:
// <server type="http"><enabled>true</enabled></server>
func (t *ServerType) UnmarshalXMLAttr(attr xml.Attr) error {
	parsed, err := ParseServerType(attr.Value)
	if err != nil {
		return err
	}
	*t = parsed
	return nil
}

// ParseServerType converts the name of a honeypot type, such as "ssh", into a
// ServerType.
func ParseServerType(name string) (ServerType, error) {
	for _, t := range []ServerType{HTTP, HTTPS, SSH, TCP, UDP} {
		if t.String() == name {
			return t, nil
		}
	}
	return 0, fmt.Errorf("invalid server type: %s", name)
}

// MarshalXMLAttr marshals a ServerType into the XML 'type' attribute.
func (t ServerType) MarshalXMLAttr(name xml.Name) (xml.Attr, error) {
	return xml.Attr{Name: name, Value: t.String()}, nil
}

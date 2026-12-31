package web

import (
	"embed"
	"encoding/csv"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/letsencrypt"
	"github.com/r-smith/deceptifeed/internal/stix"
	"github.com/r-smith/deceptifeed/internal/taxii"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// templateFS holds the web page templates and stylesheet.
//
//go:embed templates
var templateFS embed.FS

var (
	// parsedTemplates is the global cache for pre-compiled HTML templates.
	parsedTemplates = template.Must(template.ParseFS(templateFS, "templates/*.html"))

	// csvHeader is the header row used when serving the threatfeed as CSV.
	csvHeader = []string{"ip", "added", "last_seen", "hits"}
)

// handlePlain handles HTTP requests to serve the threatfeed in plain text. It
// returns a list of IP addresses that interacted with the honeypot servers.
func (s *webServer) handlePlain(w http.ResponseWriter, r *http.Request) {
	opt, err := parseParams(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	for _, entry := range s.db.Snapshot(opt.Options) {
		_, err := fmt.Fprintln(w, entry.IP)
		if err != nil {
			console.Debug(console.Feed, "Couldn't send the plain text threat feed: %v", err)
			return
		}
	}
}

// handleJSON handles HTTP requests to serve the full threatfeed in JSON
// format. It returns a JSON array containing all IoC data (IP addresses and
// their associated data).
func (s *webServer) handleJSON(w http.ResponseWriter, r *http.Request) {
	opt, err := parseParams(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := jsonv2.MarshalWrite(w, map[string]any{"threat_feed": s.db.Snapshot(opt.Options)}, jsontext.WithIndent("  ")); err != nil {
		console.Error(console.Feed, "Couldn't send the JSON threat feed: %v", err)
		return
	}
}

// handleCSV handles HTTP requests to serve the full threatfeed in CSV format.
// It returns a CSV file containing all IoC data (IP addresses and their
// associated data).
func (s *webServer) handleCSV(w http.ResponseWriter, r *http.Request) {
	opt, err := parseParams(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename=\"threatfeed-"+time.Now().Format("20060102-150405")+".csv\"")

	c := csv.NewWriter(w)
	if err := c.Write(csvHeader); err != nil {
		console.Error(console.Feed, "Couldn't send the CSV threat feed: %v", err)
		return
	}

	for _, entry := range s.db.Snapshot(opt.Options) {
		if err := c.Write([]string{
			entry.IP.String(),
			entry.Added.Format(time.RFC3339Nano),
			entry.LastSeen.Format(time.RFC3339Nano),
			strconv.Itoa(entry.Hits),
		}); err != nil {
			console.Error(console.Feed, "Couldn't send the CSV threat feed: %v", err)
			return
		}
	}

	c.Flush()
	if err := c.Error(); err != nil {
		console.Error(console.Feed, "Couldn't send the CSV threat feed: %v", err)
	}
}

// handleSTIX handles HTTP requests to serve the full threatfeed in STIX 2.1
// format. The response includes all IoC data (IP addresses and their
// associated data). The response is structured as a STIX Bundle containing
// `Indicators` (STIX Domain Objects) for each IP address in the threatfeed.
func (s *webServer) handleSTIX(w http.ResponseWriter, r *http.Request) {
	opt, err := parseParams(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	const bundle = "bundle"
	result := stix.Bundle{
		Type:    bundle,
		ID:      stix.NewID(bundle),
		Objects: s.db.Snapshot(opt.Options).ConvertToIndicators(),
	}

	w.Header().Set("Content-Type", stix.ContentType)
	if err := json.NewEncoder(w).Encode(result); err != nil {
		console.Error(console.Feed, "Couldn't send the STIX threat feed: %v", err)
	}
}

// handleTAXIIDiscovery handles the TAXII server discovery endpoint, defined as
// `/taxii2/`. It returns a list of API root URLs available on the TAXII server.
// Deceptifeed has a single API root at `/taxii2/api/`
func handleTAXIIDiscovery(w http.ResponseWriter, r *http.Request) {
	result := taxii.DiscoveryResource{
		Title:       "Deceptifeed TAXII Server",
		Description: "This TAXII server contains IP addresses observed interacting with honeypots",
		Default:     taxii.APIRoot,
		APIRoots:    []string{taxii.APIRoot},
	}

	w.Header().Set("Content-Type", taxii.ContentType)
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	if err := e.Encode(result); err != nil {
		http.Error(w, "Error encoding TAXII response", http.StatusInternalServerError)
	}
}

// handleTAXIIRoot returns general information about the requested API root.
func handleTAXIIRoot(w http.ResponseWriter, r *http.Request) {
	result := taxii.APIRootResource{
		Title:            "Deceptifeed TAXII Server",
		Versions:         []string{taxii.ContentType},
		MaxContentLength: 1,
	}

	w.Header().Set("Content-Type", taxii.ContentType)
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	if err := e.Encode(result); err != nil {
		http.Error(w, "Error encoding TAXII response", http.StatusInternalServerError)
	}
}

// handleTAXIICollections returns details about available TAXII collections
// hosted under the API root. Requests for `{api-root}/collections/` return a
// list of all available collections. Requests for
// `{api-root}/collections/{id}/` return information about the requested
// collection ID.
func handleTAXIICollections(w http.ResponseWriter, r *http.Request) {
	// Depending on the request, the result may be a single Collection or a
	// slice of Collections.
	var result any
	collections := taxii.ImplementedCollections()

	if id := r.PathValue("id"); len(id) > 0 {
		found := false
		for i, c := range collections {
			if id == c.ID || id == c.Alias {
				found = true
				result = collections[i]
				break
			}
		}
		if !found {
			handleNotFound(w, r)
			return
		}
	} else {
		result = map[string]any{"collections": collections}
	}

	w.Header().Set("Content-Type", taxii.ContentType)
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	if err := e.Encode(result); err != nil {
		http.Error(w, "Error encoding TAXII response", http.StatusInternalServerError)
	}
}

// handleTAXIIObjects returns the threatfeed as STIX objects. The objects are
// structured according to the requested TAXII collection and wrapped in a
// TAXII Envelope. Request URL format: `{api-root}/collections/{id}/objects/`.
func (s *webServer) handleTAXIIObjects(w http.ResponseWriter, r *http.Request) {
	opt, err := parseParams(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Ensure a minimum page number of 1.
	if opt.page < 1 {
		opt.page = 1
	}

	// Build the requested collection.
	result := taxii.Envelope{}
	switch r.PathValue("id") {
	case taxii.IndicatorsID, taxii.IndicatorsAlias:
		result.Objects = s.db.Snapshot(opt.Options).ConvertToIndicators()
	case taxii.ObservablesID, taxii.ObservablesAlias:
		result.Objects = s.db.Snapshot(opt.Options).ConvertToObservables()
	case taxii.SightingsID, taxii.SightingsAlias:
		result.Objects = s.db.Snapshot(opt.Options).ConvertToSightings()
	default:
		handleNotFound(w, r)
		return
	}

	// Paginate. result.Objects may be resliced depending on the requested
	// limit and page number.
	result.Objects, result.More = paginate(result.Objects, opt.limit, opt.page)

	// If more results are available, include the `next` property in the
	// response with the next page number.
	if result.More {
		if opt.page+1 > 0 {
			result.Next = strconv.Itoa(opt.page + 1)
		}
	}

	// Get the `last seen` timestamps of the first and last objects in the
	// results for setting `X-TAXII-Date-Added-` headers.
	first := time.Time{}
	last := time.Time{}
	objectCount := len(result.Objects)
	if objectCount > 0 {
		// Loop twice: the first iteration accesses the first element of the
		// Objects slice, and the second iteration accesses the last element.
		for i := range 2 {
			element := 0
			if i == 1 {
				element = len(result.Objects) - 1
			}
			timestamp := time.Time{}
			switch v := result.Objects[element].(type) {
			case stix.Indicator:
				timestamp = v.Modified
			case stix.Sighting:
				timestamp = v.LastSeen
			case stix.ObservableIP:
				timestamp = v.LastSeen
			case stix.Identity:
				timestamp = v.Created
			}
			if i == 0 {
				first = timestamp
			} else {
				last = timestamp
			}
		}
	}

	w.Header().Set("Content-Type", taxii.ContentType)
	if objectCount > 0 {
		w.Header()["X-TAXII-Date-Added-First"] = []string{first.UTC().Format(time.RFC3339)}
		w.Header()["X-TAXII-Date-Added-Last"] = []string{last.UTC().Format(time.RFC3339)}
	}
	if err := json.NewEncoder(w).Encode(result); err != nil {
		http.Error(w, "Error encoding TAXII response", http.StatusInternalServerError)
	}
}

// handleHome serves as the default landing page for the threatfeed. It shows
// the current status and how to access the threatfeed.
func (s *webServer) handleHome(w http.ResponseWriter, r *http.Request) {
	type templateData struct {
		URL        string
		Running    int
		Failed     int
		Threats    int
		LastThreat string
		EnableAtom bool
		FeedQuery  string
		AtomQuery  string
	}

	feed := s.cfg.Load().ThreatFeed
	threats := s.db.Snapshot(threatfeed.Options{SortBy: threatfeed.ByLastSeen, Descending: true})
	d := templateData{
		URL:        siteURL(r),
		Running:    s.honeypots.Count(),
		Failed:     len(s.honeypots.Failed()),
		Threats:    len(threats),
		EnableAtom: feed.Reporting.EnableAtom,
		FeedQuery:  tokenQuery(feed.Token),
		AtomQuery:  tokenQuery(feed.Reporting.Token),
	}
	if len(threats) > 0 {
		d.LastThreat = timeAgo(time.Since(threats[0].LastSeen))
	}
	_ = parsedTemplates.ExecuteTemplate(w, "home.html", d)
}

// timeAgo describes how long ago something happened, such as "5 min ago".
func timeAgo(d time.Duration) string {
	const day = 24 * time.Hour
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", d/time.Minute)
	case d < day:
		return fmt.Sprintf("%d hr ago", d/time.Hour)
	case d < 2*day:
		return "1 day ago"
	default:
		return fmt.Sprintf("%d days ago", d/day)
	}
}

// siteURL returns the URL that the browser is using, such as
// "http://192.168.0.5:9000".
func siteURL(r *http.Request) string {
	if r.TLS != nil {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}

// handleDocs serves a page with documentation for accessing the threatfeed.
func (s *webServer) handleDocs(w http.ResponseWriter, r *http.Request) {
	_ = parsedTemplates.ExecuteTemplate(w, "docs.html", map[string]string{
		"URL":   siteURL(r),
		"Token": s.cfg.Load().ThreatFeed.Token,
	})
}

// serveFile returns a handler that serves a file from the templates directory,
// such as the stylesheet.
func serveFile(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, templateFS, "templates/"+name)
	}
}

// certStates returns which honeypots are requesting their first certificate from
// Let's Encrypt, and describes the ones that couldn't get one, by port number.
func certStates(cfg *config.Config) (requesting map[uint16]bool, problems map[uint16]string) {
	requesting = make(map[uint16]bool)
	problems = make(map[uint16]string)
	for i := range cfg.Servers {
		srv := &cfg.Servers[i]
		if srv.Type != config.HTTPS || srv.Domain == "" || !srv.Enabled {
			continue
		}
		status := letsencrypt.GetStatus(srv.Domain)
		switch {
		case status.Err == nil:
			requesting[srv.Port] = status.ValidUntil.IsZero()
		case status.ValidUntil.IsZero():
			problems[srv.Port] = "couldn't get a certificate"
		default:
			problems[srv.Port] = "couldn't renew the certificate"
		}
	}
	return requesting, problems
}

// handleConfig serves a page that displays the Deceptifeed configuration.
func (s *webServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	type templateData struct {
		C            *config.Config
		Failed       map[uint16]error
		Requesting   map[uint16]bool
		CertProblems map[uint16]string
		NotifyFailed map[string]error
		Alerts       []alertRow
		Reports      []reportRow
		ExcludeCount int
		Version      string
		NavData      string
	}
	cfg := s.cfg.Load()
	requesting, certProblems := certStates(cfg)
	d := templateData{
		C:            cfg,
		Failed:       s.honeypots.Failed(),
		Requesting:   requesting,
		CertProblems: certProblems,
		NotifyFailed: s.notifier.Failed(),
		Alerts:       newAlertRows(cfg),
		Reports:      newReportRows(cfg),
		ExcludeCount: s.db.ExcludeCount(),
		Version:      config.Version,
		NavData:      "config",
	}
	_ = parsedTemplates.ExecuteTemplate(w, "config.html", d)
}

// handleHTML returns the threatfeed as a web page for viewing in a browser.
func (s *webServer) handleHTML(w http.ResponseWriter, r *http.Request) {
	opt, err := parseParams(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Set default sort if no query parameters are provided.
	if len(r.URL.Query()) == 0 {
		opt.SortBy = threatfeed.ByLastSeen
		opt.Descending = true
	}

	d := "asc"
	if opt.Descending {
		d = "desc"
	}
	var m string
	switch opt.SortBy {
	case threatfeed.ByIP:
		m = "ip"
	case threatfeed.ByAdded:
		m = "added"
	case threatfeed.ByLastSeen:
		m = "last_seen"
	case threatfeed.ByHits:
		m = "hits"
	}

	_ = parsedTemplates.ExecuteTemplate(
		w,
		"webfeed.html",
		map[string]any{"Data": s.db.Snapshot(opt.Options), "SortDirection": d, "SortMethod": m, "NavData": "webfeed"},
	)
}

// paginate returns a slice of stix.Objects for the requested page, based on
// the provided limit and page numbers. It also returns whether more items are
// available.
func paginate(items []stix.Object, limit int, page int) ([]stix.Object, bool) {
	if limit <= 0 {
		return items, false
	}
	limit = min(limit, len(items))
	if page < 1 {
		page = 1
	}

	// Determine the start index. Return an empty collection if out of bounds
	// or if the calculation overflows.
	start := (page - 1) * limit
	if start >= len(items) || start < 0 {
		return []stix.Object{}, false
	}

	// Determine the end index and whether more items are remaining.
	end := start + limit
	more := end < len(items)
	if end > len(items) {
		end = len(items)
	}

	return items[start:end], more
}

// feedOptions are the options a client can set when requesting the threatfeed.
// Limit and page are only used by TAXII.
type feedOptions struct {
	threatfeed.Options
	limit int
	page  int
}

// parseParams extracts HTTP query parameters and maps them to options for
// controlling the threatfeed output.
func parseParams(r *http.Request) (feedOptions, error) {
	opt := feedOptions{}

	// Handle TAXII parameters.
	if strings.HasPrefix(r.URL.Path, taxii.APIRoot) {
		// While TAXII requires sorting by creation date, we sort by `LastSeen`
		// instead. This is because the threatfeed is dynamic and IPs may be
		// updated. This ensures clients don't miss updates if they are only
		// looking for new entries.
		opt.SortBy = threatfeed.ByLastSeen

		var err error
		if len(r.URL.Query().Get("added_after")) > 0 {
			opt.After, err = time.Parse(time.RFC3339, r.URL.Query().Get("added_after"))
			if err != nil {
				return feedOptions{}, fmt.Errorf("invalid 'added_after' value")
			}
		}
		if len(r.URL.Query().Get("limit")) > 0 {
			opt.limit, err = strconv.Atoi(r.URL.Query().Get("limit"))
			if err != nil {
				return feedOptions{}, fmt.Errorf("invalid 'limit' value")
			}
		}
		if len(r.URL.Query().Get("next")) > 0 {
			opt.page, err = strconv.Atoi(r.URL.Query().Get("next"))
			if err != nil {
				return feedOptions{}, fmt.Errorf("invalid 'next' value")
			}
		}
		return opt, nil
	}

	switch r.URL.Query().Get("sort") {
	case "ip":
		opt.SortBy = threatfeed.ByIP
	case "last_seen":
		opt.SortBy = threatfeed.ByLastSeen
	case "added":
		opt.SortBy = threatfeed.ByAdded
	case "hits", "observations": // Version 0.70.0 and earlier used "observations".
		opt.SortBy = threatfeed.ByHits
	case "":
		// No sort option specified.
	default:
		return feedOptions{}, fmt.Errorf("invalid 'sort' value")
	}

	switch r.URL.Query().Get("direction") {
	case "asc":
		opt.Descending = false
	case "desc":
		opt.Descending = true
	case "":
		// No direction option specified.
	default:
		return feedOptions{}, fmt.Errorf("invalid 'direction' value")
	}

	if len(r.URL.Query().Get("last_seen_hours")) > 0 {
		hours, err := strconv.Atoi(r.URL.Query().Get("last_seen_hours"))
		if err != nil {
			return feedOptions{}, fmt.Errorf("invalid 'last_seen_hours' value")
		}
		opt.After = time.Now().Add(-time.Hour * time.Duration(hours))
	}

	// A blank value is an error, so it isn't mistaken for a match.
	if r.URL.Query().Has("ip") {
		ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
		if err != nil {
			return feedOptions{}, fmt.Errorf("invalid 'ip' value")
		}
		opt.IP = ip.Unmap()
	}

	return opt, nil
}

// handleNotFound returns a 404 Not Found response. This is the default
// response when a request is made to an undefined path.
func handleNotFound(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotFound)
	_ = parsedTemplates.ExecuteTemplate(w, "404.html", nil)
}

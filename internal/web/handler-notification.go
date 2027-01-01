package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/notify"
)

// notificationPage holds the data for the notification settings template. The
// values are text, so the form keeps what was entered if there's a problem.
type notificationPage struct {
	NavData string
	Error   string

	// URL is where the form is submitted.
	URL   string
	ID    string
	IsNew bool

	Enabled bool
	Name    string
	Type    string
	From    string
	To      string

	// These are used by a mail server.
	Server   string
	Port     string
	Security string
	Username string

	// Password is only what was entered in the form. The saved password is
	// never shown. NewPassword is whether to replace it.
	Password    string
	HasPassword bool
	NewPassword bool

	// These are used by Microsoft 365. The client secret works like the password.
	TenantID        string
	ClientID        string
	ClientSecret    string
	HasClientSecret bool
	NewClientSecret bool

	ClientSecretExpires string

	// These are used by webhooks. The webhook URL and the access token work like
	// the password.
	IsWebhook     bool
	WebhookURL    string
	HasWebhookURL bool
	NewWebhookURL bool
	Token         string
	HasToken      bool
	NewToken      bool

	// Headers works the same way, except that SavedHeaders has the names of the
	// saved headers.
	Headers      string
	SavedHeaders string
	NewHeaders   bool
}

// setSaved sets which of the secrets in a notification are saved.
func (p *notificationPage) setSaved(n *config.Notification) {
	p.HasPassword = n.Password.IsSet()
	p.HasClientSecret = n.ClientSecret.IsSet()
	p.HasWebhookURL = n.URL.IsSet()
	p.HasToken = n.Token.IsSet()
	if !n.HeadersEncrypted() {
		var names []string
		for _, header := range n.Headers {
			names = append(names, header.Name)
		}
		p.SavedHeaders = strings.Join(names, ", ")
	}
}

// typeWebhook is used in the address of the page for adding a webhook. The
// service is picked on the page.
const typeWebhook = "webhook"

// notifyChoice is a notification in a form that something can be sent to.
type notifyChoice struct {
	config.Notification
	Checked bool
}

// newNotifyChoices returns the choices for a form, with the given IDs checked.
func newNotifyChoices(notifications []config.Notification, ids []string) []notifyChoice {
	choices := make([]notifyChoice, len(notifications))
	for i, n := range notifications {
		choices[i] = notifyChoice{Notification: n, Checked: slices.Contains(ids, n.ID)}
	}
	return choices
}

// checked returns the notifications that are checked.
func checked(choices []notifyChoice) []config.Notification {
	var notifications []config.Notification
	for _, choice := range choices {
		if choice.Checked {
			notifications = append(notifications, choice.Notification)
		}
	}
	return notifications
}

// errNotificationNotFound is returned when there's no notification with the
// given ID.
var errNotificationNotFound = errors.New("notification not found")

// findNotification returns the notification with the given ID.
func findNotification(cfg *config.Config, id string) (*config.Notification, error) {
	i := slices.IndexFunc(cfg.Notifications, func(n config.Notification) bool { return n.ID == id })
	if i < 0 {
		return nil, errNotificationNotFound
	}
	return &cfg.Notifications[i], nil
}

// newNotificationPage returns the data for a new notification's page.
func newNotificationPage(notificationType config.NotificationType) notificationPage {
	return notificationPage{
		Enabled:  true,
		Type:     string(notificationType),
		Port:     "587",
		Security: config.MailStartTLS,
	}
}

// handleNotification serves the page for changing a notification.
func (s *webServer) handleNotification(w http.ResponseWriter, r *http.Request) {
	n, err := findNotification(s.cfg.Load(), r.PathValue("id"))
	if err != nil {
		handleNotFound(w, r)
		return
	}
	p := newNotificationPage(n.Type)
	p.setSaved(n)
	p.Enabled = n.Enabled
	p.Name = n.Name
	p.From = n.From
	p.To = strings.Join(n.To, "\n")
	switch n.Type {
	case config.NotificationEmail:
		p.Server = n.Server
		p.Port = strconv.Itoa(int(n.Port))
		p.Security = n.Security
		p.Username = n.Username
	case config.NotificationMicrosoft365:
		p.TenantID = n.TenantID
		p.ClientID = n.ClientID
		p.ClientSecretExpires = n.ClientSecretExpires
	}
	switch {
	case n.Password.Encrypted:
		p.Error = "The saved password can't be read, so it needs to be entered again."
	case n.ClientSecret.Encrypted:
		p.Error = "The saved client secret can't be read, so it needs to be entered again."
	case n.URL.Encrypted:
		p.Error = "The saved URL can't be read, so it needs to be entered again."
	case n.Token.Encrypted:
		p.Error = "The saved access token can't be read, so it needs to be entered again."
	case n.HeadersEncrypted():
		p.Error = "The saved headers can't be read, so they need to be entered again."
	}
	showNotification(w, r, p, nil)
}

// handleNotificationSubmit handles the submitted form for changing a
// notification.
func (s *webServer) handleNotificationSubmit(w http.ResponseWriter, r *http.Request) {
	s.saveNotification(w, r, func(cfg *config.Config) (*config.Notification, error) {
		return findNotification(cfg, r.PathValue("id"))
	})
}

// handleNewNotification serves the page for adding a notification.
func (s *webServer) handleNewNotification(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Query().Get("type") {
	case string(config.NotificationEmail):
		showNotification(w, r, newNotificationPage(config.NotificationEmail), nil)
	case typeWebhook:
		showNotification(w, r, newNotificationPage(config.NotificationSlack), nil)
	default:
		handleNotFound(w, r)
	}
}

// handleNewNotificationSubmit handles the submitted form for adding a
// notification.
func (s *webServer) handleNewNotificationSubmit(w http.ResponseWriter, r *http.Request) {
	s.saveNotification(w, r, func(cfg *config.Config) (*config.Notification, error) {
		cfg.Notifications = append(cfg.Notifications, config.Notification{ID: newID()})
		return &cfg.Notifications[len(cfg.Notifications)-1], nil
	})
}

// handleDeleteNotification deletes a notification and returns to the Config
// page.
func (s *webServer) handleDeleteNotification(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.changeConfig(r, func(cfg *config.Config) error {
		if _, err := findNotification(cfg, id); err != nil {
			return err
		}
		cfg.DeleteNotification(id)
		return nil
	})
	if errors.Is(err, errNotificationNotFound) {
		handleNotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, formMessage(err), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// saveNotification saves the submitted form to the notification returned by
// find. It returns to the Config page, or shows the form again with an error.
func (s *webServer) saveNotification(w http.ResponseWriter, r *http.Request, find func(*config.Config) (*config.Notification, error)) {
	p := readNotificationForm(r)

	err := s.changeConfig(r, func(cfg *config.Config) error {
		n, err := find(cfg)
		if err != nil {
			return err
		}
		p.setSaved(n)
		for _, other := range cfg.Notifications {
			if other.ID != n.ID && strings.EqualFold(other.Name, p.Name) {
				return formError(fmt.Sprintf("Another notification is already named %q.", other.Name))
			}
		}
		return parseNotification(&p, n)
	})
	if errors.Is(err, errNotificationNotFound) {
		handleNotFound(w, r)
		return
	}
	if err != nil {
		showNotification(w, r, p, err)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// handleTestNotification sends a test message using the submitted form, without
// saving it. The response is a message to show on the page.
func (s *webServer) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	var n config.Notification
	if id := r.URL.Query().Get("id"); id != "" {
		saved, err := findNotification(s.cfg.Load(), id)
		if err != nil {
			http.Error(w, "This notification was deleted.", http.StatusNotFound)
			return
		}
		n = *saved
	}

	p := readNotificationForm(r)
	p.setSaved(&n)
	if err := parseNotification(&p, &n); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	body := fmt.Sprintf("This is a test of the %q notification from Deceptifeed on %s.\n\nIf you received this, it's working.\n", n.Name, config.Hostname)
	err := notify.SendNow(n, notify.Message{Subject: "Deceptifeed test message", Text: body, Data: map[string]any{"type": "test"}})
	s.notifier.SetResult(n, err)
	if err != nil {
		http.Error(w, fmt.Sprintf("The test failed: %v", err), http.StatusBadGateway)
		return
	}
	fmt.Fprint(w, "The test message was sent.")
}

// readNotificationForm returns the submitted form.
func readNotificationForm(r *http.Request) notificationPage {
	text := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	return notificationPage{
		Enabled:         r.PostFormValue("enabled") != "",
		Name:            text("name"),
		Type:            text("type"),
		From:            text("from"),
		To:              text("to"),
		Server:          text("server"),
		Port:            text("port"),
		Security:        text("security"),
		Username:        text("username"),
		Password:        r.PostFormValue("password"),
		NewPassword:     r.PostFormValue("newPassword") != "",
		TenantID:        text("tenantID"),
		ClientID:        text("clientID"),
		ClientSecret:    text("clientSecret"),
		NewClientSecret: r.PostFormValue("newClientSecret") != "",

		ClientSecretExpires: text("clientSecretExpires"),

		WebhookURL:    text("webhookURL"),
		NewWebhookURL: r.PostFormValue("newWebhookURL") != "",
		Token:         text("token"),
		NewToken:      r.PostFormValue("newToken") != "",
		Headers:       text("headers"),
		NewHeaders:    r.PostFormValue("newHeaders") != "",
	}
}

// parseNotification updates a notification with the submitted form. Only the
// settings for the notification's type are kept.
func parseNotification(p *notificationPage, n *config.Notification) error {
	if p.Name == "" {
		return formError("Enter a name.")
	}

	updated := config.Notification{
		ID:      n.ID,
		Type:    config.NotificationType(p.Type),
		Name:    p.Name,
		Enabled: p.Enabled,
	}
	var err error
	switch {
	case updated.Type == config.NotificationEmail:
		err = parseMailServer(p, n, &updated)
	case updated.Type == config.NotificationMicrosoft365:
		err = parseMicrosoft365(p, n, &updated)
	case updated.Type.IsWebhook():
		err = parseWebhook(p, n, &updated)
	}
	if err != nil {
		return err
	}
	*n = updated
	return nil
}

// parseAddresses updates the addresses for an email.
func parseAddresses(p *notificationPage, n *config.Notification) error {
	if _, err := mail.ParseAddress(p.From); err != nil {
		return formError("The from address must be an email address.")
	}
	n.From = p.From

	for line := range strings.Lines(p.To) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, err := mail.ParseAddress(line); err != nil {
			return formError(fmt.Sprintf("%q isn't an email address. Enter one address per line.", line))
		}
		n.To = append(n.To, line)
	}
	if len(n.To) == 0 {
		return formError("Enter at least one address to send to.")
	}
	return nil
}

// parseMailServer updates the settings for a mail server. The old settings are
// used for the saved password.
func parseMailServer(p *notificationPage, old *config.Notification, n *config.Notification) error {
	if err := parseAddresses(p, n); err != nil {
		return err
	}
	if !isServerName(p.Server) {
		return formError("The server must be a name or an IP address, without a port.")
	}
	port, err := parseNumber(p.Port, 1, 65535, 0)
	if err != nil || port == 0 {
		return formError("The port must be between 1 and 65535.")
	}

	// The saved password is removed with the username, and it's only used with
	// the server it was entered for.
	password := config.Secret{Value: p.Password}
	if p.HasPassword && !p.NewPassword {
		password = old.Password
		if p.Username == "" {
			password = config.Secret{}
		} else if !strings.EqualFold(p.Server, old.Server) {
			p.NewPassword = true
			return formError("The mail server was changed, so the password needs to be entered again.")
		}
	}
	if p.Username == "" && password.IsSet() {
		return formError("Enter a username.")
	}

	n.Server = p.Server
	n.Port = uint16(port)
	n.Security = p.Security
	n.Username = p.Username
	n.Password = password
	return nil
}

// parseMicrosoft365 updates the settings for Microsoft 365. The old settings are
// used for the saved client secret.
func parseMicrosoft365(p *notificationPage, old *config.Notification, n *config.Notification) error {
	if err := parseAddresses(p, n); err != nil {
		return err
	}
	if p.TenantID == "" {
		return formError("Enter the tenant ID.")
	}
	if p.ClientID == "" {
		return formError("Enter the client ID.")
	}
	secret := config.Secret{Value: p.ClientSecret}
	if p.HasClientSecret && !p.NewClientSecret {
		secret = old.ClientSecret
	}
	if !secret.IsSet() {
		return formError("Enter the client secret.")
	}
	if _, err := time.Parse(time.DateOnly, p.ClientSecretExpires); err != nil && p.ClientSecretExpires != "" {
		return formError("The expiry date must be a date like 2028-11-23.")
	}

	n.TenantID = p.TenantID
	n.ClientID = p.ClientID
	n.ClientSecret = secret
	n.ClientSecretExpires = p.ClientSecretExpires
	return nil
}

// parseWebhook updates the settings for a webhook. The old settings are used for
// the saved URL, access token, and headers.
func parseWebhook(p *notificationPage, old *config.Notification, n *config.Notification) error {
	n.URL = config.Secret{Value: p.WebhookURL}
	if p.HasWebhookURL && !p.NewWebhookURL {
		if n.Type != old.Type {
			p.NewWebhookURL = true
			return formError("The service was changed, so the URL needs to be entered again.")
		}
		n.URL = old.URL
	}
	if !n.URL.Encrypted && !config.IsWebURL(n.URL.Value) {
		return formError("Enter a URL that starts with https:// or http://.")
	}

	// The saved access token and headers are only used with the server they were
	// entered for.
	isNewServer := n.URLHost() != old.URLHost()
	switch n.Type {
	case config.NotificationNtfy:
		if !p.HasToken || p.NewToken {
			n.Token = config.Secret{Value: p.Token}
			return nil
		}
		if isNewServer {
			p.NewToken = true
			return formError("The server was changed, so the access token needs to be entered again.")
		}
		n.Token = old.Token
	case config.NotificationJSON:
		if p.SavedHeaders == "" || p.NewHeaders {
			var err error
			n.Headers, err = parseHeaders(p.Headers)
			return err
		}
		if isNewServer {
			p.NewHeaders = true
			return formError("The server was changed, so the headers need to be entered again.")
		}
		n.Headers = old.Headers
	}
	return nil
}

// parseHeaders returns the HTTP headers in a form value, with one on each line.
func parseHeaders(text string) ([]config.Header, error) {
	var headers []config.Header
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !config.IsHeaderName(name) || value == "" {
			return nil, formError("Enter one header per line, like X-API-Key: your-key.")
		}
		headers = append(headers, config.Header{Name: name, Secret: config.Secret{Value: value}})
	}
	return headers, nil
}

// isServerName returns whether a form value is a host name or an IP address.
func isServerName(value string) bool {
	if _, err := netip.ParseAddr(value); err == nil {
		return true
	}
	return value != "" && !strings.ContainsAny(value, ":/@[] \t")
}

// showNotification displays the form. If formErr is set, it's shown above the
// form.
func showNotification(w http.ResponseWriter, r *http.Request, p notificationPage, formErr error) {
	p.NavData = "config"
	p.ID = r.PathValue("id")
	p.IsNew = p.ID == ""
	p.IsWebhook = config.NotificationType(p.Type).IsWebhook()
	p.URL = "/config/notification/" + p.ID
	if p.IsNew {
		p.URL = "/config/notification/new?type=" + string(config.NotificationEmail)
		if p.IsWebhook {
			p.URL = "/config/notification/new?type=" + typeWebhook
		}
	}
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "notification.html", p)
}

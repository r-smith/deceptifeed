package web

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/netip"
	"slices"
	"strconv"
	"strings"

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

	Enabled  bool
	Name     string
	From     string
	To       string
	Server   string
	Port     string
	Security string
	Username string

	// Password is only what was entered in the form. The saved password is
	// never shown. NewPassword is whether to replace it.
	Password    string
	HasPassword bool
	NewPassword bool
}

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

// handleNotification serves the page for changing a notification.
func (s *webServer) handleNotification(w http.ResponseWriter, r *http.Request) {
	n, err := findNotification(s.cfg.Load(), r.PathValue("id"))
	if err != nil {
		handleNotFound(w, r)
		return
	}
	p := notificationPage{
		Enabled:     n.Enabled,
		Name:        n.Name,
		From:        n.From,
		To:          strings.Join(n.To, "\n"),
		Server:      n.Server,
		Port:        strconv.Itoa(int(n.Port)),
		Security:    n.Security,
		Username:    n.Username,
		HasPassword: n.Password.IsSet(),
	}
	if n.Password.Encrypted {
		p.Error = "The saved password can't be read, so it needs to be entered again."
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
	if r.URL.Query().Get("type") != string(config.NotificationEmail) {
		handleNotFound(w, r)
		return
	}
	showNotification(w, r, notificationPage{Enabled: true, Port: "587", Security: config.MailStartTLS}, nil)
}

// handleNewNotificationSubmit handles the submitted form for adding a
// notification.
func (s *webServer) handleNewNotificationSubmit(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("type") != string(config.NotificationEmail) {
		handleNotFound(w, r)
		return
	}
	s.saveNotification(w, r, func(cfg *config.Config) (*config.Notification, error) {
		cfg.Notifications = append(cfg.Notifications, config.Notification{
			ID:   strings.ToLower(rand.Text()[:8]),
			Type: config.NotificationEmail,
		})
		return &cfg.Notifications[len(cfg.Notifications)-1], nil
	})
}

// handleDeleteNotification deletes a notification and returns to the Config
// page.
func (s *webServer) handleDeleteNotification(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.changeConfig(func(cfg *config.Config) error {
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

	err := s.changeConfig(func(cfg *config.Config) error {
		n, err := find(cfg)
		if err != nil {
			return err
		}
		p.HasPassword = n.Password.IsSet()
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

// handleTestNotification sends a test email using the submitted form, without
// saving it. The response is a message to show on the page.
func (s *webServer) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	n := config.Notification{Type: config.NotificationEmail}
	if id := r.URL.Query().Get("id"); id != "" {
		saved, err := findNotification(s.cfg.Load(), id)
		if err != nil {
			http.Error(w, "This notification was deleted.", http.StatusNotFound)
			return
		}
		n = *saved
	}

	p := readNotificationForm(r)
	p.HasPassword = n.Password.IsSet()
	if err := parseNotification(&p, &n); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	body := fmt.Sprintf("This is a test of the %q notification from Deceptifeed on %s.\n\nIf you received this, it's working.\n", n.Name, config.Hostname)
	err := notify.SendEmail(n, notify.Message{Subject: "Deceptifeed test email", Text: body})
	s.notifier.SetResult(n, err)
	if err != nil {
		http.Error(w, fmt.Sprintf("The email couldn't be sent: %v", err), http.StatusBadGateway)
		return
	}
	fmt.Fprint(w, "The test email was sent.")
}

// readNotificationForm returns the submitted form.
func readNotificationForm(r *http.Request) notificationPage {
	text := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	return notificationPage{
		Enabled:     r.PostFormValue("enabled") != "",
		Name:        text("name"),
		From:        text("from"),
		To:          text("to"),
		Server:      text("server"),
		Port:        text("port"),
		Security:    text("security"),
		Username:    text("username"),
		Password:    r.PostFormValue("password"),
		NewPassword: r.PostFormValue("newPassword") != "",
	}
}

// parseNotification updates a notification with the submitted form.
func parseNotification(p *notificationPage, n *config.Notification) error {
	if p.Name == "" {
		return formError("Enter a name.")
	}
	if _, err := mail.ParseAddress(p.From); err != nil {
		return formError("The from address must be an email address.")
	}
	var to []string
	for line := range strings.Lines(p.To) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, err := mail.ParseAddress(line); err != nil {
			return formError(fmt.Sprintf("%q isn't an email address. Enter one address per line.", line))
		}
		to = append(to, line)
	}
	if len(to) == 0 {
		return formError("Enter at least one address to send to.")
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
		password = n.Password
		if p.Username == "" {
			password = config.Secret{}
		} else if !strings.EqualFold(p.Server, n.Server) {
			p.NewPassword = true
			return formError("The mail server was changed, so the password needs to be entered again.")
		}
	}
	if p.Username == "" && password.IsSet() {
		return formError("Enter a username.")
	}

	n.Enabled = p.Enabled
	n.Name = p.Name
	n.From = p.From
	n.To = to
	n.Server = p.Server
	n.Port = uint16(port)
	n.Security = p.Security
	n.Username = p.Username
	n.Password = password
	return nil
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
	p.URL = "/config/notification/" + p.ID
	if p.ID == "" {
		p.URL = "/config/notification/new?type=email"
		p.IsNew = true
	}
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "notification.html", p)
}

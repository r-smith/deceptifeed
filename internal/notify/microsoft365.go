package notify

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/r-smith/deceptifeed/internal/config"
)

// These are the addresses of Microsoft's servers.
var (
	microsoftLoginURL = "https://login.microsoftonline.com"
	microsoftGraphURL = "https://graph.microsoft.com"
)

// microsoftErrors explains common error codes.
var microsoftErrors = map[string]string{
	"AADSTS7000215":               "The client secret is wrong. Use the secret's Value, not its Secret ID.",
	"AADSTS7000222":               "The client secret has expired. Create a new one in the app registration's Certificates & secrets.",
	"AADSTS700016":                "The client ID wasn't found in this tenant. Check the client ID and tenant ID.",
	"AADSTS90002":                 "The tenant ID wasn't found. Use the Directory (tenant) ID from Microsoft Entra.",
	"AADSTS900023":                "The tenant ID wasn't found. Use the Directory (tenant) ID from Microsoft Entra.",
	"ErrorAccessDenied":           "The app isn't allowed to send as this mailbox. Check that it has the Mail.Send application permission, with admin consent.",
	"ErrorInvalidUser":            "The from address isn't a Microsoft 365 mailbox in this tenant.",
	"MailboxNotEnabledForRESTAPI": "The from address isn't a Microsoft 365 mailbox in this tenant.",
	"ResourceNotFound":            "The from address isn't a Microsoft 365 mailbox in this tenant.",
}

// sendMicrosoft365 sends an email using the Microsoft Graph API. It's sent by the
// mailbox with the given from address.
func sendMicrosoft365(n config.Notification, from string, email []byte) error {
	token, err := requestToken(n)
	if err != nil {
		return fmt.Errorf("Microsoft 365 sign-in failed: %w", err)
	}

	address := microsoftGraphURL + "/v1.0/users/" + url.PathEscape(from) + "/sendMail"
	r, err := http.NewRequest(http.MethodPost, address, strings.NewReader(base64.StdEncoding.EncodeToString(email)))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "text/plain")

	var result struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	status, err := request(r, &result)
	if err == nil && status != http.StatusAccepted {
		err = microsoftError(status, result.Error.Code, result.Error.Message)
	}
	if err != nil {
		return fmt.Errorf("Microsoft 365 didn't send the email: %w", err)
	}
	return nil
}

// requestToken signs in with the client secret. It returns a temporary token for
// sending email.
func requestToken(n config.Notification) (string, error) {
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {n.ClientID},
		"client_secret": {n.ClientSecret.Value},
		"scope":         {microsoftGraphURL + "/.default"},
	}
	address := microsoftLoginURL + "/" + url.PathEscape(n.TenantID) + "/oauth2/v2.0/token"
	r, err := http.NewRequest(http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	var result struct {
		Token string `json:"access_token"`
		Error string `json:"error_description"`
	}
	status, err := request(r, &result)
	if err != nil {
		return "", err
	}
	if result.Token == "" {
		// The message starts with the code. Leave out the IDs and the time at the
		// end.
		message, _, _ := strings.Cut(result.Error, "Trace ID:")
		code, _, _ := strings.Cut(message, ":")
		return "", microsoftError(status, code, message)
	}
	return result.Token, nil
}

// microsoftError returns the error to show for a response from Microsoft.
func microsoftError(status int, code string, message string) error {
	if explanation, found := microsoftErrors[code]; found {
		return fmt.Errorf("%s (%s)", explanation, code)
	}
	if status == http.StatusTooManyRequests {
		return errors.New("The app is sending too often.")
	}
	// The message can have line breaks.
	message = strings.Join(strings.Fields(message), " ")
	return fmt.Errorf("%s (HTTP %d)", cmp.Or(message, http.StatusText(status)), status)
}

// request sends a request and reads the JSON in the response into result. It
// returns the status code.
func request(r *http.Request, result any) (int, error) {
	client := http.Client{Timeout: emailTimeout}
	resp, err := client.Do(r)
	if err != nil {
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			err = urlErr.Err
		}
		return 0, fmt.Errorf("couldn't connect to %s: %w", r.URL.Host, err)
	}
	defer resp.Body.Close()

	// A response without JSON leaves the result blank.
	const maxSize = 1 << 20
	_ = json.NewDecoder(io.LimitReader(resp.Body, maxSize)).Decode(result)
	return resp.StatusCode, nil
}

package webhook

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// RegisterInfo is the parsed result of the webhook's GET /v1/register-url.
type RegisterInfo struct {
	Code           string
	WebhookURL     string
	HMACSecretHash string
	ExpiresIn      int
}

// ErrBindRefused means the webhook refused to issue a code (403): either it is
// not bound yet and the bind token was missing or wrong, or it is already bound.
var ErrBindRefused = errors.New("webhook /v1/register-url returned 403: the bind token is missing or wrong, or the webhook is already bound")

// FetchRegisterURL calls GET {webhookURL}/v1/register-url and parses out the
// one-time code, the webhook's self-reported public URL, and the HMAC secret
// hash (carried in the registrationUrl query string). bindToken, when set, goes
// in the x-tv-bind-token header: an unbound webhook asks for it.
func FetchRegisterURL(hc *http.Client, webhookURL, bindToken string) (*RegisterInfo, error) {
	base := strings.TrimRight(webhookURL, "/")
	req, err := http.NewRequest(http.MethodGet, base+"/v1/register-url", nil)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	if bindToken != "" {
		req.Header.Set("x-tv-bind-token", bindToken)
	}
	// Never follow a redirect: Go would send the bind token header on to the
	// new address, which can be another host or plain http. A redirect then
	// ends as a non-200 answer below.
	noRedirect := *hc
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reaching webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return nil, ErrBindRefused
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("webhook /v1/register-url returned %d", resp.StatusCode)
	}
	var raw struct {
		RegistrationURL string `json:"registrationUrl"`
		Code            string `json:"code"`
		ExpiresIn       int    `json:"expiresIn"`
		WebhookURL      string `json:"webhookUrl"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decoding /v1/register-url: %w", err)
	}
	// url.Parse rarely errors for strings; this mainly guards the nil-u deref below.
	u, err := url.Parse(raw.RegistrationURL)
	if err != nil {
		return nil, fmt.Errorf("parsing registrationUrl: %w", err)
	}
	hash := u.Query().Get("hmac_hash")
	if raw.Code == "" || raw.WebhookURL == "" || hash == "" {
		return nil, fmt.Errorf("webhook /v1/register-url response incomplete")
	}
	return &RegisterInfo{
		Code:           raw.Code,
		WebhookURL:     raw.WebhookURL,
		HMACSecretHash: hash,
		ExpiresIn:      raw.ExpiresIn,
	}, nil
}

// CheckHealth calls GET {webhookURL}/v1/health and returns nil only when the
// webhook reports healthy.
func CheckHealth(hc *http.Client, webhookURL string) error {
	base := strings.TrimRight(webhookURL, "/")
	resp, err := hc.Get(base + "/v1/health")
	if err != nil {
		return fmt.Errorf("reaching webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("webhook /v1/health returned %d", resp.StatusCode)
	}
	var raw struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return fmt.Errorf("decoding /v1/health: %w", err)
	}
	if raw.Status != "healthy" {
		return fmt.Errorf("webhook reports status %q", raw.Status)
	}
	return nil
}

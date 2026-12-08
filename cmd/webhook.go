package cmd

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/c-lgrant/tvault/internal/api"
	"github.com/c-lgrant/tvault/internal/clierr"
	"github.com/c-lgrant/tvault/internal/webhook"
	"github.com/spf13/cobra"
)

// webhookHTTP is package-level so tests can substitute a fake client.
var webhookHTTP = &http.Client{Timeout: 15 * time.Second}

var webhookCmd = &cobra.Command{
	Use:     "webhook",
	Aliases: []string{"wh"},
	Short:   "Connect your own Token Vault webhook",
	// Runnable only to give removed subcommands (init, up, down) cobra's usual
	// unknown-command error; a group command otherwise swallows them and
	// prints help.
	Args: cobra.ArbitraryArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return &clierr.CLIError{Kind: clierr.KindUser, Command: cmd.CommandPath(),
				Message: fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath()),
				Hint:    "available: bind, status. To run the reference webhook, see examples/webhook"}
		}
		return cmd.Help()
	},
}

var webhookBindCmd = &cobra.Command{
	Use:   "bind",
	Short: "Bind a running webhook to your vault (no browser)",
	Long: `Fetches the one-time registration code from the webhook at --url and binds
it to your vault. Deploy the reference webhook first (see examples/webhook).

Before the first bind, the webhook asks for its bind token. Pass the bind link
as --url (https://<webhook>/bind?token=<token>). The webhook writes the token to
its logs (a line that starts with [bind]) at start (Node) or when /bind is opened.`,
	Args: cobra.NoArgs,
	RunE: runWebhookBind,
}

// normalizeWebhookURL trims whitespace and trailing slashes and assumes https
// when the user typed a bare hostname.
func normalizeWebhookURL(s string) string {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	if s != "" && !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return s
}

// splitBindLink accepts the webhook URL or its bind link
// (https://wh.example/bind?token=...), and returns the webhook URL and the
// bind token. A plain URL gives an empty token.
func splitBindLink(raw string) (string, string) {
	s := normalizeWebhookURL(raw)
	u, err := url.Parse(s)
	if err != nil {
		return s, ""
	}
	// A bind link is /bind with a token or tv query. Anything else stays as
	// given: a webhook may live under a path that ends in /bind. A malformed
	// query is not a bind link, so it cannot give a silently empty token.
	q, qerr := url.ParseQuery(u.RawQuery)
	if qerr != nil || (!q.Has("token") && !q.Has("tv")) || !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/bind") {
		return s, ""
	}
	token := q.Get("token")
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/bind")
	return strings.TrimRight(u.String(), "/"), token
}

// webhookOrigin is the scheme, host and port of raw, lower-cased, with the
// scheme's default port filled in; "" when raw is not an absolute URL.
func webhookOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func runWebhookBind(cmd *cobra.Command, _ []string) error {
	rawURL, _ := cmd.Flags().GetString("url")
	whURL, bindToken := splitBindLink(rawURL)
	if whURL == "" {
		return &clierr.CLIError{Kind: clierr.KindUser, Command: cmd.CommandPath(),
			Message: "--url is required: the public URL of your running webhook"}
	}
	if u, err := url.Parse(whURL); err != nil || u.Hostname() == "" ||
		!(u.Scheme == "https" || (u.Scheme == "http" && api.IsLoopbackHost(u.Hostname()))) {
		return &clierr.CLIError{Kind: clierr.KindUser, Command: cmd.CommandPath(),
			Message: "--url must be an https URL (http is only accepted for localhost)",
			Hint:    "your webhook's ticket and credentials travel to this address, so it must be https"}
	}
	cc, err := resolve(cmd)
	if err != nil {
		return err
	}
	if err := webhook.CheckHealth(webhookHTTP, whURL); err != nil {
		return &clierr.CLIError{Kind: clierr.KindUser, Command: cmd.CommandPath(),
			Message: "webhook is not reachable — is it running? " + err.Error()}
	}
	info, err := webhook.FetchRegisterURL(webhookHTTP, whURL, bindToken)
	if errors.Is(err, webhook.ErrBindRefused) {
		return &clierr.CLIError{Kind: clierr.KindUser, Command: cmd.CommandPath(), Message: err.Error(),
			Hint: "before the first bind, pass --url https://<webhook>/bind?token=<token>. The webhook writes the token to its logs: open /bind once, then look for the [bind] line"}
	}
	if err != nil {
		return &clierr.CLIError{Kind: clierr.KindUser, Command: cmd.CommandPath(), Message: err.Error()}
	}
	if webhookOrigin(info.WebhookURL) != webhookOrigin(whURL) {
		return &clierr.CLIError{Kind: clierr.KindUser, Command: cmd.CommandPath(),
			Message: fmt.Sprintf("the webhook reports its address as %s, which is not the --url you gave (%s); nothing was bound",
				safeText(info.WebhookURL), safeText(whURL)),
			Hint: "check the webhook's public URL setting, or pass the URL it reports"}
	}
	res, err := cc.Client.WebhookBind(info.Code, info.WebhookURL, info.HMACSecretHash)
	if err != nil {
		return enrich(cmd, cc, err)
	}
	cmd.PrintErrf("Webhook bound. Vault mode: %s. Capabilities: %s\n",
		res.VaultMode, strings.Join(res.WebhookCapabilities, ", "))
	return nil
}

var webhookStatusCmd = &cobra.Command{
	Use:     "status",
	Aliases: []string{"stat"},
	Short:   "Show the control plane's view of your webhook",
	Args:    cobra.NoArgs,
	RunE:    runWebhookStatus,
}

func runWebhookStatus(cmd *cobra.Command, _ []string) error {
	cc, err := resolve(cmd)
	if err != nil {
		return err
	}
	st, err := cc.Client.VaultWebhookInfo()
	if err != nil {
		return enrich(cmd, cc, err)
	}
	cmd.Printf("vault mode: %s\n", st.VaultMode)
	if st.Webhook == nil {
		cmd.Println("webhook   : not bound — run `tvault webhook bind --url <webhook-url>`")
		return nil
	}
	cmd.Printf("url       : %s\n", st.Webhook.URL)
	cmd.Printf("status    : %s\n", st.Webhook.Status)
	cmd.Printf("last check: %s (%s)\n", st.Webhook.LastHealthCheck, st.Webhook.LastHealthStatus)
	// Direct probe from this machine, independent of the control plane's check.
	if err := webhook.CheckHealth(webhookHTTP, st.Webhook.URL); err != nil {
		cmd.Printf("probe     : unreachable (%s)\n", err)
	} else {
		cmd.Printf("probe     : healthy\n")
	}
	if len(st.Capabilities) > 0 {
		cmd.Printf("caps      : %s\n", strings.Join(st.Capabilities, ", "))
	}
	return nil
}

func init() {
	webhookBindCmd.Flags().String("url", "", "public URL of your running webhook, or its bind link (/bind?token=...) before the first bind (required)")
	webhookCmd.AddCommand(webhookBindCmd, webhookStatusCmd)
	rootCmd.AddCommand(webhookCmd)
}

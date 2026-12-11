package resolve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"gitlab.com/okin-jp-group/fediprobe"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/upstream/uphttp"
)

// Canonical finds the canonical host of a Mastodon account (spec 4: the
// host of its WebFinger subject, LOCAL_DOMAIN when it differs from the
// server). A server can only claim a domain that delegates back to it, so
// no server can take over another domain's people.
type Canonical struct {
	HTTP   *http.Client
	Prober *fediprobe.Prober
}

// errTemporary: the answer must not fall back to the server host, which
// would give the same person a second sub.
var errTemporary = &oidc.UserError{Msg: "サーバーへの確認が一時的に失敗しました。時間をおいてお試しください。"}

func (c *Canonical) Host(ctx context.Context, t oidc.Target, id identity.Identity) (string, error) {
	server := strings.ToLower(t.APIHostOrHost())
	if id.Software != "mastodon" {
		return server, nil
	}
	var jrd struct {
		Subject string `json:"subject"`
	}
	u := t.API() + "/.well-known/webfinger?resource=" + url.QueryEscape("acct:"+id.Username+"@"+server)
	err := uphttp.Get(ctx, c.HTTP, u, "", &jrd)
	var se *uphttp.StatusError
	switch {
	case errors.As(err, &se) && (se.Status == 429 || se.Status >= 500):
		return "", errTemporary
	case errors.As(err, &se):
		slog.Info("webfinger: no subject, using server host", "server", server, "status", se.Status)
		return server, nil
	case err != nil:
		return "", errTemporary
	}
	acct, ok := strings.CutPrefix(jrd.Subject, "acct:")
	user, domain, ok2 := strings.Cut(acct, "@")
	if !ok || !ok2 || !strings.EqualFold(user, id.Username) {
		return server, nil
	}
	domain, err = fediprobe.NormalizeHost(domain)
	if err != nil {
		return "", fmt.Errorf("webfinger subject %q: %w", jrd.Subject, err)
	}
	if domain == server {
		return server, nil
	}
	back, err := c.Prober.LookupAccountHost(ctx, id.Username, domain)
	if errors.Is(err, fediprobe.ErrAccountHostTemporary) {
		return "", errTemporary
	}
	if err != nil || back != server {
		return "", fmt.Errorf("webfinger: %s claims %s, which points to %q (%v)", server, domain, back, err)
	}
	return domain, nil
}

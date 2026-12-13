// Package misskey logs in to Misskey servers with MiAuth (zero permissions,
// preferred) or Misskey's OAuth2 (read:account, only where MiAuth is missing).
package misskey

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/upstream/uphttp"
)

// User is the part of Misskey's UserDetailed the bridge reads.
type User struct {
	ID            string    `json:"id"`
	Username      string    `json:"username"`
	Host          *string   `json:"host"`
	Name          *string   `json:"name"`
	AvatarURL     *string   `json:"avatarUrl"`
	IsBot         bool      `json:"isBot"`
	IsDeleted     bool      `json:"isDeleted"`
	IsLocked      bool      `json:"isLocked"`
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     *string   `json:"updatedAt"`
	Birthday      *string   `json:"birthday"`
	Lang          *string   `json:"lang"`
	VerifiedLinks []string  `json:"verifiedLinks"`
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Identity maps a local user of t's server.
func (u User) Identity(t oidc.Target) (identity.Identity, error) {
	if u.ID == "" || u.Username == "" {
		return identity.Identity{}, errors.New("misskey: user without id or username")
	}
	if u.Host != nil {
		return identity.Identity{}, fmt.Errorf("misskey: remote user %s@%s", u.Username, *u.Host)
	}
	id := identity.Identity{
		Software:  "misskey",
		Host:      t.Host,
		ID:        u.ID,
		Username:  u.Username,
		Name:      str(u.Name),
		Picture:   str(u.AvatarURL),
		Profile:   t.API() + "/@" + u.Username,
		ActorURI:  t.API() + "/users/" + u.ID,
		Bot:       u.IsBot,
		Locked:    u.IsLocked,
		Birthdate: str(u.Birthday),
		Locale:    str(u.Lang),
		CreatedAt: u.CreatedAt,
	}
	if len(u.VerifiedLinks) > 0 {
		id.Website = u.VerifiedLinks[0]
	}
	if u.UpdatedAt != nil {
		if ts, err := time.Parse(time.RFC3339, *u.UpdatedAt); err == nil {
			id.UpdatedAt = ts
		}
	}
	return id, nil
}

// revoke gives a token back with i/revoke-token (Misskey 2026.9.0 and later;
// older servers answer an error, which the caller only logs).
func revoke(ctx context.Context, c *http.Client, t oidc.Target, token string) error {
	return uphttp.PostJSON(ctx, c, t.API()+"/api/i/revoke-token", map[string]string{"i": token, "token": token}, nil)
}

// MiAuth logs in with a zero-permission MiAuth session.
type MiAuth struct {
	HTTP    *http.Client
	AppName string // shown on Misskey's consent page
	IconURL string // optional
}

func (m *MiAuth) Start(_ context.Context, t oidc.Target, callback string) (string, map[string]string, error) {
	session := uphttp.UUID()
	q := url.Values{"name": {m.AppName}, "callback": {callback}}
	if m.IconURL != "" {
		q.Set("icon", m.IconURL)
	}
	return t.API() + "/miauth/" + session + "?" + q.Encode(), map[string]string{"session": session}, nil
}

func (m *MiAuth) Finish(ctx context.Context, r *http.Request, t oidc.Target, _ string, st map[string]string) (identity.Identity, error) {
	session := st["session"]
	got := r.URL.Query().Get("session")
	if session == "" || subtle.ConstantTimeCompare([]byte(got), []byte(session)) != 1 {
		return identity.Identity{}, errors.New("miauth: session mismatch")
	}
	var res struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
		User  User   `json:"user"`
	}
	if err := uphttp.PostJSON(ctx, m.HTTP, t.API()+"/api/miauth/"+session+"/check", struct{}{}, &res); err != nil {
		return identity.Identity{}, err
	}
	if !res.OK || res.Token == "" {
		return identity.Identity{}, &oidc.UserError{Msg: "サーバーでの許可を確認できませんでした。もう一度ログインしてください。"}
	}
	id, err := res.User.Identity(t)
	id.Token = res.Token
	return id, err
}

func (m *MiAuth) Revoke(ctx context.Context, t oidc.Target, token string) error {
	return revoke(ctx, m.HTTP, t, token)
}

// OAuth2 logs in with Misskey's IndieAuth-style OAuth2. The client ID is the
// bridge's client information page (ClientPage).
type OAuth2 struct {
	HTTP     *http.Client
	ClientID string // issuer + "/client"
}

// Scope is the least Misskey OAuth2 accepts that still reads /api/i.
const Scope = "read:account"

func (o *OAuth2) Start(_ context.Context, t oidc.Target, callback string) (string, map[string]string, error) {
	if t.AuthURL == "" || t.TokenURL == "" {
		return "", nil, errors.New("misskey oauth2: endpoints unknown")
	}
	v, ch := uphttp.PKCE()
	state := uphttp.Random(16)
	q := url.Values{
		"response_type": {"code"}, "client_id": {o.ClientID}, "redirect_uri": {callback},
		"scope": {Scope}, "state": {state}, "code_challenge": {ch}, "code_challenge_method": {"S256"},
	}
	return t.AuthURL + "?" + q.Encode(), map[string]string{"state": state, "verifier": v}, nil
}

func (o *OAuth2) Finish(ctx context.Context, r *http.Request, t oidc.Target, callback string, st map[string]string) (identity.Identity, error) {
	tok, err := uphttp.OAuthCode(ctx, o.HTTP, r, t.TokenURL, callback, st, url.Values{"client_id": {o.ClientID}})
	if err != nil {
		return identity.Identity{}, err
	}
	var u User
	if err := uphttp.PostJSON(ctx, o.HTTP, t.API()+"/api/i", map[string]string{"i": tok}, &u); err != nil {
		return identity.Identity{Token: tok}, err
	}
	id, err := u.Identity(t)
	id.Token = tok
	return id, err
}

func (o *OAuth2) Revoke(ctx context.Context, t oidc.Target, token string) error {
	return revoke(ctx, o.HTTP, t, token)
}

// ClientPage serves the client information page Misskey reads to verify
// the redirect URI (h-app microformat plus a Link header).
func ClientPage(clientID, redirect, name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", "<"+redirect+">; rel=\"redirect_uri\"")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600, no-transform")
		_ = clientTmpl.Execute(w, struct{ ID, Redirect, Name string }{clientID, redirect, name})
	})
}

var clientTmpl = template.Must(template.New("client").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>{{.Name}}</title>
<link rel="redirect_uri" href="{{.Redirect}}">
</head><body>
<div class="h-app"><a href="{{.ID}}" class="u-url p-name">{{.Name}}</a></div>
</body></html>`))

// Package mastodon logs in to Mastodon-compatible servers with OAuth. The
// app is registered per host on first use and cached (spec 3).
package mastodon

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/upstream/uphttp"
)

// App is a registered OAuth application on one host.
type App struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Scope        string `json:"-"`
}

// AppStore caches registrations. Losing it only means registering again.
type AppStore interface {
	Get(ctx context.Context, host string) (*App, error) // nil, nil when absent
	Put(ctx context.Context, host string, a *App) error
	Delete(ctx context.Context, host string) error
}

// MemoryAppStore is the store for stateless mode.
type MemoryAppStore struct {
	mu   sync.Mutex
	apps map[string]*App
}

func (s *MemoryAppStore) Get(_ context.Context, h string) (*App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.apps[h], nil
}

func (s *MemoryAppStore) Put(_ context.Context, h string, a *App) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.apps == nil {
		s.apps = map[string]*App{}
	}
	s.apps[h] = a
	return nil
}

func (s *MemoryAppStore) Delete(_ context.Context, h string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.apps, h)
	return nil
}

// Scopes, least first: profile (Mastodon 4.3+) reads only verify_credentials;
// older servers do not know it, so read:accounts is the fallback.
var Scopes = []string{"profile", "read:accounts"}

// Mastodon implements oidc.Upstream.
type Mastodon struct {
	HTTP    *http.Client
	Apps    AppStore
	AppName string
	Website string
	mu      sync.Mutex // serializes registration
}

func (m *Mastodon) app(ctx context.Context, t oidc.Target, callback string) (*App, error) {
	if a, err := m.Apps.Get(ctx, t.API()); err != nil || a != nil {
		return a, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, err := m.Apps.Get(ctx, t.API()); err != nil || a != nil {
		return a, err
	}
	var last error
	for _, sc := range Scopes {
		var a App
		err := uphttp.PostForm(ctx, m.HTTP, t.API()+"/api/v1/apps", url.Values{
			"client_name": {m.AppName}, "redirect_uris": {callback}, "scopes": {sc}, "website": {m.Website},
		}, "", &a)
		var se *uphttp.StatusError
		if errors.As(err, &se) && se.Status == http.StatusUnprocessableEntity {
			last = err // unknown scope on this server; try the next one
			continue
		}
		if err != nil {
			return nil, err
		}
		if a.ClientID == "" || a.ClientSecret == "" {
			return nil, errors.New("mastodon: app registration without credentials")
		}
		a.Scope = sc
		return &a, m.Apps.Put(ctx, t.API(), &a)
	}
	return nil, last
}

func (m *Mastodon) Start(ctx context.Context, t oidc.Target, callback string) (string, map[string]string, error) {
	a, err := m.app(ctx, t, callback)
	if err != nil {
		return "", nil, err
	}
	v, ch := uphttp.PKCE()
	state := uphttp.Random(16)
	q := url.Values{
		"response_type": {"code"}, "client_id": {a.ClientID}, "redirect_uri": {callback},
		"scope": {a.Scope}, "state": {state}, "code_challenge": {ch}, "code_challenge_method": {"S256"},
	}
	auth := t.API() + "/oauth/authorize"
	if t.AuthURL != "" {
		auth = t.AuthURL
	}
	return auth + "?" + q.Encode(), map[string]string{"state": state, "verifier": v, "client": a.ClientID}, nil
}

func (m *Mastodon) Finish(ctx context.Context, r *http.Request, t oidc.Target, callback string, st map[string]string) (identity.Identity, error) {
	a, err := m.Apps.Get(ctx, t.API())
	if err != nil {
		return identity.Identity{}, err
	}
	if a == nil || a.ClientID != st["client"] {
		return identity.Identity{}, &oidc.UserError{Msg: "ログインの途中でブリッジの登録が変わりました。もう一度ログインしてください。"}
	}
	tokenURL := t.API() + "/oauth/token"
	if t.TokenURL != "" {
		tokenURL = t.TokenURL
	}
	tok, err := uphttp.OAuthCode(ctx, m.HTTP, r, tokenURL, callback, st,
		url.Values{"client_id": {a.ClientID}, "client_secret": {a.ClientSecret}})
	var se *uphttp.StatusError
	if errors.As(err, &se) && se.Code == "invalid_client" {
		// The server forgot the app: register again next time (once per login).
		m.Apps.Delete(ctx, t.API())
		return identity.Identity{}, &oidc.UserError{Msg: "サーバー側でブリッジの登録が消えていました。もう一度ログインしてください。"}
	}
	if err != nil {
		return identity.Identity{}, err
	}
	var acc Account
	if err := uphttp.Get(ctx, m.HTTP, t.API()+"/api/v1/accounts/verify_credentials", tok, &acc); err != nil {
		return identity.Identity{Token: tok}, err
	}
	id, err := acc.Identity(t)
	id.Token = tok
	return id, err
}

func (m *Mastodon) Revoke(ctx context.Context, t oidc.Target, token string) error {
	a, err := m.Apps.Get(ctx, t.API())
	if err != nil || a == nil {
		return fmt.Errorf("mastodon: no app to revoke with: %v", err)
	}
	return uphttp.PostForm(ctx, m.HTTP, t.API()+"/oauth/revoke", url.Values{
		"token": {token}, "client_id": {a.ClientID}, "client_secret": {a.ClientSecret},
	}, "", nil)
}

// Account is the part of Mastodon's CredentialAccount the bridge reads.
type Account struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	Acct        string    `json:"acct"`
	DisplayName string    `json:"display_name"`
	Avatar      string    `json:"avatar"`
	URL         string    `json:"url"`
	URI         string    `json:"uri"`
	Bot         bool      `json:"bot"`
	Locked      bool      `json:"locked"`
	CreatedAt   time.Time `json:"created_at"`
	Fields      []struct {
		Value      string  `json:"value"`
		VerifiedAt *string `json:"verified_at"`
	} `json:"fields"`
	Source struct {
		Language string `json:"language"`
	} `json:"source"`
	// Liveness fields (spec 8): state on verify_credentials with
	// allow_nonfunctional, suspended/memorial on public lookup.
	Suspended bool `json:"suspended"`
	Memorial  bool `json:"memorial"`
	State     *struct {
		Functional bool   `json:"functional"`
		ErrorCode  string `json:"error_code"`
	} `json:"state"`
}

var hrefRe = regexp.MustCompile(`href="([^"]+)"`)

// Identity maps the account. Mastodon has no updated_at; DB modes fill it in
// when they see a change.
func (a Account) Identity(t oidc.Target) (identity.Identity, error) {
	if a.ID == "" || a.Username == "" {
		return identity.Identity{}, errors.New("mastodon: account without id or username")
	}
	if strings.Contains(a.Acct, "@") {
		return identity.Identity{}, fmt.Errorf("mastodon: remote account %s", a.Acct)
	}
	id := identity.Identity{
		Software:  "mastodon",
		Host:      t.Host,
		ID:        a.ID,
		Username:  a.Username,
		Name:      a.DisplayName,
		Picture:   a.Avatar,
		Profile:   a.URL,
		ActorURI:  a.URI,
		Bot:       a.Bot,
		Locked:    a.Locked,
		Locale:    a.Source.Language,
		CreatedAt: a.CreatedAt,
	}
	for _, f := range a.Fields {
		if f.VerifiedAt == nil {
			continue
		}
		if m := hrefRe.FindStringSubmatch(f.Value); m != nil {
			u := html.UnescapeString(m[1])
			if p, err := url.Parse(u); err == nil && (p.Scheme == "https" || p.Scheme == "http") {
				id.Website = u
				break
			}
		}
	}
	return id, nil
}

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

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/budget"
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

// Registration failure backoff (spec 6): a host whose app registration
// fails is not retried at once. The wait doubles per consecutive
// failure, from regBackoffBase to regBackoffMax, and a success clears
// it. Without this, every unauthenticated login attempt to such a host
// would send another registration POST upstream.
const (
	regBackoffBase = time.Minute
	regBackoffMax  = 30 * time.Minute
	// maxRegFailures bounds the failure map; hosts are input-controlled.
	maxRegFailures = 4096
)

type regFailure struct {
	count int
	until time.Time
}

// Mastodon implements oidc.Upstream.
type Mastodon struct {
	HTTP    *http.Client
	Apps    AppStore
	AppName string
	Website string
	// Budget caps concurrent upstream work (spec 6); nil is unlimited.
	// A slot is taken only while registering an app that is not cached
	// yet; a cached app takes none.
	Budget *budget.Limiter
	// Now is the clock for the failure backoff; nil means time.Now.
	Now func() time.Time

	regLocks keyedMutex // serializes registration per host
	failMu   sync.Mutex
	failures map[string]regFailure
}

func (m *Mastodon) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// keyedMutex serializes work per key without blocking other keys: one
// slow host's registration must not queue every other host behind it.
type keyedMutex struct {
	mu    sync.Mutex
	locks map[string]*keyedLock
}

type keyedLock struct {
	mu   sync.Mutex
	refs int
}

func (k *keyedMutex) lock(key string) func() {
	k.mu.Lock()
	if k.locks == nil {
		k.locks = map[string]*keyedLock{}
	}
	l, ok := k.locks[key]
	if !ok {
		l = &keyedLock{}
		k.locks[key] = l
	}
	l.refs++
	k.mu.Unlock()

	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		k.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(k.locks, key)
		}
		k.mu.Unlock()
	}
}

// backoffUntil reports whether registration for key is in its failure
// backoff, and until when.
func (m *Mastodon) backoffUntil(key string) (time.Time, bool) {
	m.failMu.Lock()
	defer m.failMu.Unlock()
	f, ok := m.failures[key]
	return f.until, ok && m.now().Before(f.until)
}

func (m *Mastodon) recordFailure(key string) {
	now := m.now()
	m.failMu.Lock()
	defer m.failMu.Unlock()
	if m.failures == nil {
		m.failures = map[string]regFailure{}
	}
	if _, ok := m.failures[key]; !ok && len(m.failures) >= maxRegFailures {
		for k, v := range m.failures {
			if !now.Before(v.until) {
				delete(m.failures, k)
			}
		}
		if len(m.failures) >= maxRegFailures {
			oldest, first := "", true
			for k, v := range m.failures {
				if first || v.until.Before(m.failures[oldest].until) {
					oldest, first = k, false
				}
			}
			delete(m.failures, oldest)
		}
	}
	f := m.failures[key]
	f.count++
	wait := regBackoffBase << (f.count - 1)
	if wait > regBackoffMax || wait <= 0 {
		wait = regBackoffMax
	}
	f.until = now.Add(wait)
	m.failures[key] = f
}

func (m *Mastodon) clearFailure(key string) {
	m.failMu.Lock()
	delete(m.failures, key)
	m.failMu.Unlock()
}

var errRegBackoff = &oidc.UserError{Msg: "サーバーへの登録に失敗しました。少し時間をおいて、もう一度お試しください。"}

func (m *Mastodon) app(ctx context.Context, t oidc.Target, callback string) (*App, error) {
	if a, err := m.Apps.Get(ctx, t.API()); err != nil || a != nil {
		return a, err
	}
	if _, inBackoff := m.backoffUntil(t.API()); inBackoff {
		// No upstream call and no budget slot while backing off. The
		// user-facing error also keeps the caller from invalidating the
		// probe record, which would force a re-probe per attempt.
		return nil, errRegBackoff
	}
	release, err := m.Budget.Acquire(t.APIHostOrHost())
	if err != nil {
		return nil, err // nothing was sent; not a registration failure
	}
	defer release()
	unlock := m.regLocks.lock(t.API())
	defer unlock()
	if a, err := m.Apps.Get(ctx, t.API()); err != nil || a != nil {
		return a, err
	}
	if _, inBackoff := m.backoffUntil(t.API()); inBackoff {
		return nil, errRegBackoff // a concurrent attempt just failed
	}
	a, err := m.register(ctx, t, callback)
	if err != nil {
		m.recordFailure(t.API())
		return nil, err
	}
	m.clearFailure(t.API())
	return a, nil
}

func (m *Mastodon) register(ctx context.Context, t oidc.Target, callback string) (*App, error) {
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
		if err := m.Apps.Put(ctx, t.API(), &a); err != nil {
			return nil, err
		}
		return &a, nil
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

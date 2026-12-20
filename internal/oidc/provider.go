package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/okinjp/fedimtx-bridge/internal/budget"
	"github.com/okinjp/fedimtx-bridge/internal/identity"
	"github.com/okinjp/fedimtx-bridge/internal/keys"
	"github.com/okinjp/fedimtx-bridge/internal/seal"
)

// Lifetimes from spec 10.
const (
	FlowTTL        = 10 * time.Minute
	CodeTTL        = 60 * time.Second
	IDTokenTTL     = 5 * time.Minute
	AccessTokenTTL = 5 * time.Minute
	ProbeTimeout   = 10 * time.Second
)

// Invalidator is an optional Resolver method: a login on the detected
// method failed in a way that suggests the detection is stale.
type Invalidator interface {
	Invalidate(ctx context.Context, host, reason string)
}

// Target is where one login goes upstream.
type Target struct {
	Method   string `json:"m"`            // "miauth", "misskey-oauth2" or "mastodon"
	Host     string `json:"h"`            // canonical host (the acct domain)
	APIHost  string `json:"a,omitempty"`  // where the API lives, when not Host
	Username string `json:"u,omitempty"`  // what the user typed, if a handle
	AuthURL  string `json:"au,omitempty"` // OAuth authorization endpoint (Misskey OAuth2)
	TokenURL string `json:"tu,omitempty"` // OAuth token endpoint (Misskey OAuth2)
}

// APIHostOrHost is the server's host.
func (t Target) APIHostOrHost() string {
	if t.APIHost != "" {
		return t.APIHost
	}
	return t.Host
}

// API is the https base URL of the upstream API.
func (t Target) API() string {
	if t.APIHost != "" {
		return "https://" + t.APIHost
	}
	return "https://" + t.Host
}

// Resolver turns what the user typed (a handle or a host) into a Target.
type Resolver interface {
	Resolve(ctx context.Context, input string) (Target, error)
}

// Upstream runs one login method against an upstream server.
type Upstream interface {
	// Start returns where to send the browser and what to keep until the
	// callback. callback is the bridge URL the upstream must return to.
	Start(ctx context.Context, t Target, callback string) (redirect string, state map[string]string, err error)
	// Finish reads the callback request and returns who logged in, with the
	// upstream token in Identity.Token.
	Finish(ctx context.Context, r *http.Request, t Target, callback string, state map[string]string) (identity.Identity, error)
	// Revoke gives the upstream token back. Best effort (spec 3).
	Revoke(ctx context.Context, t Target, token string) error
}

// ErrDenied is returned by Finish when the user refused upstream.
var ErrDenied = errors.New("upstream: access denied")

// UserError is shown to the user as is.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

// Client is a registered relying party with its secret loaded.
type Client struct {
	ID           string
	Secret       []byte
	RedirectURIs []string
}

func (c *Client) allows(redirect string) bool {
	for _, r := range c.RedirectURIs {
		if r == redirect {
			return true
		}
	}
	return false
}

func (c *Client) checkSecret(s string) bool {
	a := sha256.Sum256([]byte(s))
	b := sha256.Sum256(c.Secret)
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// Recommended is one upstream server offered as a shortcut on the
// login page (spec 10). Name is an optional display name; Host is the
// value submitted, exactly as if the person had typed the server name.
type Recommended struct {
	Host string
	Name string
}

// Gate decides whether a person may sign in (abuse gates, deny list).
type Gate func(ctx context.Context, id identity.Identity, sub string) error

// AuthResult is what a DB-mode login yields: the person's stored sub, the
// identity claims are made from (the primary account), and the localpart
// fixed when the person was created (spec 4, 5, 11).
type AuthResult struct {
	Sub       string
	Identity  identity.Identity
	Localpart string
	// SessionGen is the person's session generation (spec 5); the
	// bridge session issued for this login carries it, and a later
	// generation bump invalidates that session.
	SessionGen int64
	// NeedsConfirm says this login would create a new person and the
	// caller did not allow creation yet: show the register
	// confirmation (spec 5) and call again with creation allowed, or
	// abandon. Nothing was created and no gate slot was consumed.
	NeedsConfirm bool
}

// Authenticator is the DB-mode login path (M5). When set, it replaces the
// stateless sub computation, gate call and immediate token revoke: it
// creates or finds the person, applies the gates and holds, stores the
// upstream token encrypted and revokes the previous one.
type Authenticator interface {
	// Login finds or creates the person. With allowCreate false a login
	// that would create a new person instead returns NeedsConfirm
	// after the creation checks (cooldown, hold, gates) have passed
	// without consuming them; existing-person logins proceed as usual.
	Login(ctx context.Context, t Target, method string, id identity.Identity, allowCreate bool) (AuthResult, error)
	// Link adds the just-proven upstream account to the person sub
	// (spec 5: only while logged in to the bridge).
	Link(ctx context.Context, sub string, t Target, method string, id identity.Identity) error
	// Reauth is the step-up proof for account management (spec 5): the
	// just-proven upstream account must already be linked to the person
	// sub — someone else's account proves nothing about this person.
	// It returns the person's current session generation.
	Reauth(ctx context.Context, sub string, t Target, method string, id identity.Identity) (int64, error)
}

// MatrixRegistrar is the optional Authenticator extension for
// linking a proven upstream account to an existing Matrix account
// (spec 11): adding it to the person that account already belongs
// to, or creating that person for a password-only account.
// associate registers the downstream pre-approval for a new
// person's sub; it is called only in the second shape, before the
// person is created, so a failure records nothing and the attempt
// can be retried.
type MatrixRegistrar interface {
	RegisterMatrix(ctx context.Context, t Target, method string, id identity.Identity, matrixUserID string, associate func(sub string) error) (AuthResult, error)
}

// MatrixLinker proves control of an existing Matrix account and
// registers the downstream association (spec 11). VerifyPassword
// returns the homeserver's user ID; a refused proof is an error the
// caller shows as one generic message, never distinguishing unknown
// account from wrong password. Associate registers the
// pre-approval with the homeserver and confirms it was accepted:
// an error means refused or unconfirmed, and the link must not be
// recorded — the login after a refused associate would silently
// create a new Matrix account (spec 11).
type MatrixLinker interface {
	VerifyPassword(ctx context.Context, user, password string) (string, error)
	Associate(ctx context.Context, providerID, userID, sub string) error
}

// AccountInfo is one linked account as the account page shows it.
type AccountInfo struct {
	Host     string
	ID       string
	Acct     string
	Software string
	Primary  bool
	Dead     string // dead reason, "" when alive
}

// AccountManager backs the /account page in DB modes.
type AccountManager interface {
	// SessionValid says whether a bridge session issued under gen is
	// still the person's current generation (spec 5). A withdrawn or
	// re-registered person, or an admin generation bump after a theft,
	// makes older sessions invalid even though their cookie has not
	// expired.
	SessionValid(ctx context.Context, sub string, gen int64) (bool, error)
	Accounts(ctx context.Context, sub string) ([]AccountInfo, error)
	Unlink(ctx context.Context, sub, host, id string) error
	SetPrimary(ctx context.Context, sub, host, id string) error
	Withdraw(ctx context.Context, sub string) error
}

// Provider is the OpenID Provider.
type Provider struct {
	Issuer string
	// OperatorURL, when set, is linked as 運用者情報 in the footer of
	// every browser page.
	OperatorURL string
	// Recommended, when non-empty, is shown on the login page as
	// one-tap server shortcuts (spec 10). Display only.
	Recommended []Recommended
	// MatrixServerName is the server_name part of Matrix user IDs
	// (@localpart:server_name), shown on the pending-link question so
	// the person sees which Matrix account the new account would join.
	// Empty shows @localpart only.
	MatrixServerName string
	Keys             *keys.Set
	Clients          map[string]*Client
	Flow             *seal.Sealer // cookie key
	Code             *seal.Sealer // code key
	SubKey           []byte
	Localpart        func(id identity.Identity) string
	Claims           identity.Options
	Resolver         Resolver
	Upstreams        map[string]Upstream
	Gate             Gate
	// Canonical gives the canonical host of a logged-in account (spec 4).
	// nil keeps the host the resolver found.
	Canonical func(ctx context.Context, t Target, id identity.Identity) (string, error)
	// Stateless revokes the upstream token right after login (spec 3). DB
	// modes keep it instead (M5).
	Stateless bool
	// Auth, when set, is the DB-mode login path. Session then also keeps
	// a bridge session cookie so accounts can be linked (spec 5) and the
	// login page mentions the periodic liveness check (spec 8).
	Auth     Authenticator
	Accounts AccountManager
	Session  bool
	// MatrixLink, when set (and Auth implements MatrixRegistrar and
	// MatrixServerName is known), offers the existing-Matrix-account
	// choice at the register confirmation (spec 11): prove the
	// Matrix password here, confirm the link, and the downstream
	// login lands on that account instead of creating a new one.
	// Nil keeps the two choices there were.
	MatrixLink MatrixLinker
	// LinkFresh and DestructiveFresh are the step-up windows (spec 5):
	// how fresh the person's own last upstream authentication must be
	// to start linking another account, or to unlink / withdraw.
	// Zero keeps the defaults (60 and 15 minutes).
	LinkFresh        time.Duration
	DestructiveFresh time.Duration
	// Budget caps concurrent upstream work (spec 6); nil is unlimited.
	// The callback takes one slot for the whole upstream confirmation
	// (Finish, the stateless revoke and the canonical-host check), so
	// a callback with a made-up code cannot send unbounded token
	// exchanges upstream. The resolver and the Mastodon app
	// registration take their own slots only on cache misses.
	Budget *budget.Limiter
	Now    func() time.Time
	// consumed holds register-confirmation nonces already spent, so
	// a double submit or replayed flow cookie cannot create twice
	// or issue a second code (spec 5). In memory like the gate
	// counters: on several nodes a replay to another node could
	// still proceed, but person creation itself is unique in the
	// store, so the worst case is a second login code for the same
	// person, not a second person.
	consumedMu sync.Mutex
	consumed   map[string]time.Time
	// matrixAttempts counts refused Matrix password proofs per
	// register-confirmation nonce (spec 11), server-side so replaying
	// the flow cookie cannot reset it. In memory like consumed: on
	// several nodes the cap is per node, and the homeserver's own
	// login rate limit still applies underneath.
	matrixAttempts map[string]matrixAttempt
	// Insecure drops the Secure flag and __Host- prefix on the cookie. Tests only.
	Insecure bool
}

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Register adds every endpoint to mux.
func (p *Provider) Register(mux *http.ServeMux) {
	(&Handler{Discovery: NewDiscovery(p.Issuer), Keys: p.Keys, Now: p.now}).Register(mux)
	mux.HandleFunc("GET /history.js", p.historyJS)
	mux.Handle("GET /authorize", secure(http.HandlerFunc(p.authorize)))
	mux.Handle("POST /authorize", secure(http.HandlerFunc(p.login)))
	mux.Handle("GET /callback/{method}", secure(http.HandlerFunc(p.callback)))
	mux.Handle("POST /register", secure(http.HandlerFunc(p.register)))
	mux.Handle("POST /pending-link", secure(http.HandlerFunc(p.pendingLink)))
	mux.Handle("POST /pending-matrix", secure(http.HandlerFunc(p.pendingMatrix)))
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /userinfo", p.userinfo)
	mux.HandleFunc("POST /userinfo", p.userinfo)
	p.registerAccount(mux)
}

// secure sets headers for pages a browser shows. No form-action: Chrome
// applies it to the redirect after the form, which goes upstream.
func secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: some browsers serialise
		// the Origin of a form POST as "null" under no-referrer,
		// which the same-origin check then cannot verify. Nothing
		// leaks cross-origin either way.
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

var randRead = rand.Read

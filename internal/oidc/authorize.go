package oidc

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/budget"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// flow is the in-progress login, kept in an encrypted cookie for FlowTTL.
type flow struct {
	ClientID    string            `json:"c"`
	RedirectURI string            `json:"r"`
	State       string            `json:"s,omitempty"`
	Nonce       string            `json:"n,omitempty"`
	Challenge   string            `json:"pk"`
	Scopes      []string          `json:"sc"`
	Target      *Target           `json:"t,omitempty"`
	Up          map[string]string `json:"up,omitempty"`
	// LinkSub, when set, makes this an account-linking flow for that
	// person instead of a downstream login (spec 5). No code is issued.
	LinkSub string `json:"ls,omitempty"`
	// ReauthSub, when set, makes this a step-up re-authentication for
	// that person (spec 5): the upstream account proven must already be
	// linked to them, and success only refreshes the session's
	// authentication time. No code is issued.
	ReauthSub string `json:"rs,omitempty"`
	// Pending, when set, is a proven upstream account whose login
	// would create a new person, held in this sealed cookie while
	// the register confirmation is shown (spec 5). The token rides
	// here only for that prompt's lifetime (FlowTTL) so confirming
	// does not send the person upstream again; declining revokes it.
	Pending *pendingRegister `json:"pr,omitempty"`
}

// pendingRegister is the proven account behind the register
// confirmation. ID is a one-time nonce: the confirming (or
// declining) POST consumes it, so a replayed cookie or a double
// submit cannot create twice or issue a second code.
type pendingRegister struct {
	ID       string            `json:"id"`
	Method   string            `json:"m"`
	Identity identity.Identity `json:"i"`
	Token    string            `json:"tok,omitempty"`
}

// code is the authorization code, a sealed self-contained token (CodeTTL).
type code struct {
	ClientID    string         `json:"c"`
	RedirectURI string         `json:"r"`
	Challenge   string         `json:"pk"`
	Nonce       string         `json:"n,omitempty"`
	Scopes      []string       `json:"sc"`
	Sub         string         `json:"sub"`
	AuthTime    int64          `json:"at"`
	UserInfo    map[string]any `json:"ui"`
}

const (
	flowPurpose    = "fedimtx-bridge/flow/v1"
	codePurpose    = "fedimtx-bridge/code/v1"
	sessionPurpose = "fedimtx-bridge/session/v1"
	// SessionTTL is how long a bridge session lasts for linking and
	// account management. Downstream logins still go upstream every time.
	SessionTTL = 30 * 24 * time.Hour
)

func (p *Provider) cookieName() string {
	if p.Insecure {
		return "fmb-flow"
	}
	return "__Host-fmb-flow"
}

func (p *Provider) setFlow(w http.ResponseWriter, f *flow) error {
	v, err := p.Flow.Seal(flowPurpose, f, FlowTTL)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: p.cookieName(), Value: v, Path: "/", MaxAge: int(FlowTTL.Seconds()),
		HttpOnly: true, Secure: !p.Insecure, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (p *Provider) clearFlow(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: p.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !p.Insecure, SameSite: http.SameSiteLaxMode,
	})
}

func (p *Provider) getFlow(r *http.Request) (*flow, bool) {
	c, err := r.Cookie(p.cookieName())
	if err != nil {
		return nil, false
	}
	var f flow
	if p.Flow.Open(flowPurpose, c.Value, &f) != nil {
		return nil, false
	}
	return &f, true
}

// hostOf is the host part of a URL, "" when it does not parse.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

// hasSession says whether a valid bridge session exists, for showing
// the /account entrance on the login page. Any failure is just "no":
// the link is a convenience, not a gate.
func (p *Provider) hasSession(r *http.Request) bool {
	if !p.Session || p.Accounts == nil {
		return false
	}
	_, ok, err := p.validSession(r)
	return err == nil && ok
}

// authorize validates the request and shows the handle form. Until client_id
// and redirect_uri check out, errors are shown here and never redirected.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cl, ok := p.Clients[q.Get("client_id")]
	if !ok {
		p.page(w, http.StatusBadRequest, pageData{Error: "不明なクライアントです。"})
		return
	}
	redirect := q.Get("redirect_uri")
	if !cl.allows(redirect) {
		p.page(w, http.StatusBadRequest, pageData{Error: "redirect_uri が登録されたものと一致しません。"})
		return
	}
	f := &flow{ClientID: cl.ID, RedirectURI: redirect, State: q.Get("state"), Nonce: q.Get("nonce")}
	fail := func(e, desc string) { redirectError(w, r, f, e, desc) }
	switch {
	case q.Has("request") || q.Has("request_uri"):
		fail("request_not_supported", "")
		return
	case q.Get("response_type") != "code":
		fail("unsupported_response_type", "only code is supported")
		return
	case q.Get("response_mode") != "" && q.Get("response_mode") != "query":
		fail("invalid_request", "only response_mode=query is supported")
		return
	case q.Get("code_challenge_method") != "S256" || !validChallenge(q.Get("code_challenge")):
		fail("invalid_request", "PKCE with S256 is required")
		return
	case len(f.Nonce) > 512 || len(f.State) > 1024:
		fail("invalid_request", "state or nonce too long")
		return
	}
	f.Challenge = q.Get("code_challenge")
	f.Scopes = knownScopes(q.Get("scope"))
	if !has(f.Scopes, "openid") {
		fail("invalid_scope", "openid is required")
		return
	}
	if q.Get("prompt") == "none" {
		// Every login goes upstream, so there is never a silent one.
		fail("login_required", "")
		return
	}
	if err := p.setFlow(w, f); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	p.page(w, http.StatusOK, pageData{Form: true, Handle: q.Get("login_hint"), Dest: hostOf(redirect), AccountLink: p.hasSession(r)})
}

// login takes the handle and sends the browser upstream.
func (p *Provider) login(w http.ResponseWriter, r *http.Request) {
	if o := r.Header.Get("Origin"); o != "" && o != originOf(p.Issuer) {
		http.Error(w, "cross-origin request", http.StatusForbidden)
		return
	}
	f, ok := p.getFlow(r)
	if !ok {
		p.page(w, http.StatusBadRequest, pageData{Error: "ログインの有効期限が切れました。ログインし直してください。"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	input := strings.TrimSpace(r.PostFormValue("handle"))
	if input == "" {
		p.page(w, http.StatusOK, pageData{Form: true, Error: "アカウントかサーバーを入力してください。", Dest: hostOf(f.RedirectURI)})
		return
	}
	t, err := p.Resolver.Resolve(r.Context(), input)
	if err != nil {
		if errors.Is(err, budget.ErrBusy) {
			w.Header().Set("Retry-After", "5")
		}
		p.page(w, http.StatusOK, pageData{Form: true, Handle: input, Error: userMessage(err, "このサーバーにはログインできません。"), Dest: hostOf(f.RedirectURI)})
		return
	}
	up, ok := p.Upstreams[t.Method]
	if !ok {
		p.page(w, http.StatusOK, pageData{Form: true, Handle: input, Error: "このサーバーの方式には対応していません。", Dest: hostOf(f.RedirectURI)})
		return
	}
	dest, state, err := up.Start(r.Context(), t, p.callbackURL(t.Method))
	if err != nil {
		slog.Warn("upstream start failed", "host", t.Host, "method", t.Method, "err", err)
		// A budget refusal sent nothing upstream, so the detection is
		// not stale: never invalidate for it (that would force a
		// re-probe and make the flood worse). User-facing errors
		// (including registration backoff) likewise do not invalidate.
		if inv, ok := p.Resolver.(Invalidator); ok &&
			!errors.Is(err, budget.ErrBusy) && userMessage(err, "") == "" {
			inv.Invalidate(r.Context(), t.Host, "start: "+err.Error())
		}
		if errors.Is(err, budget.ErrBusy) {
			w.Header().Set("Retry-After", "5")
		}
		p.page(w, http.StatusOK, pageData{Form: true, Handle: input, Error: userMessage(err, "サーバーに接続できませんでした。"), Dest: hostOf(f.RedirectURI)})
		return
	}
	f.Target, f.Up = &t, state
	if err := p.setFlow(w, f); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (p *Provider) callbackURL(method string) string { return p.Issuer + "/callback/" + method }

// session is the bridge login kept for account linking/management (DB
// modes). It never substitutes for an upstream login downstream: every
// downstream login goes upstream again. Gen is the person's session
// generation at issue time; a generation bump (withdrawal and
// re-registration, or the admin CLI after a theft) invalidates it
// before its 30 days run out. AuthAt is when the person themselves
// last authenticated upstream (the downstream login that issued this
// session, or a step-up re-authentication) in Unix nanoseconds; the
// destructive account operations require it to be fresh (spec 5).
// Liveness checks never move it: they prove the account exists, not
// that the person is present.
type session struct {
	Sub    string `json:"sub"`
	Gen    int64  `json:"gen"`
	AuthAt int64  `json:"auth_at"` // Unix nanoseconds
}

// Step-up windows (spec 5) when the provider is not configured.
const (
	DefaultLinkFresh        = 60 * time.Minute
	DefaultDestructiveFresh = 15 * time.Minute
)

func (p *Provider) linkFresh() time.Duration {
	if p.LinkFresh > 0 {
		return p.LinkFresh
	}
	return DefaultLinkFresh
}

func (p *Provider) destructiveFresh() time.Duration {
	if p.DestructiveFresh > 0 {
		return p.DestructiveFresh
	}
	return DefaultDestructiveFresh
}

// freshAuth says whether the session's last upstream authentication is
// within window. A session without an authentication time (issued
// before step-up existed) is never fresh.
func (p *Provider) freshAuth(s session, window time.Duration) bool {
	if s.AuthAt <= 0 {
		return false
	}
	return p.now().Sub(time.Unix(0, s.AuthAt)) <= window
}

func (p *Provider) sessionCookieName() string {
	if p.Insecure {
		return "fmb-session"
	}
	return "__Host-fmb-session"
}

func (p *Provider) setSession(w http.ResponseWriter, sub string, gen int64) {
	v, err := p.Flow.Seal(sessionPurpose,
		session{Sub: sub, Gen: gen, AuthAt: p.now().UnixNano()}, SessionTTL)
	if err != nil {
		slog.Warn("session seal failed", "err", err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: p.sessionCookieName(), Value: v, Path: "/", MaxAge: int(SessionTTL.Seconds()),
		HttpOnly: true, Secure: !p.Insecure, SameSite: http.SameSiteLaxMode,
	})
}

func (p *Provider) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: p.sessionCookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !p.Insecure, SameSite: http.SameSiteLaxMode,
	})
}

func (p *Provider) getSession(r *http.Request) (session, bool) {
	c, err := r.Cookie(p.sessionCookieName())
	if err != nil {
		return session{}, false
	}
	var s session
	if p.Flow.Open(sessionPurpose, c.Value, &s) != nil || s.Sub == "" {
		return session{}, false
	}
	return s, true
}

// validSession is getSession plus the generation check against the
// database (spec 5): the cookie alone is not enough, because a session
// must stop working when the person withdraws, re-registers, or an
// admin bumps the generation after a theft. Without an account
// manager there is nothing to check against, so the session is refused
// rather than trusted on the cookie alone.
func (p *Provider) validSession(r *http.Request) (session, bool, error) {
	s, ok := p.getSession(r)
	if !ok {
		return session{}, false, nil
	}
	if p.Accounts == nil {
		return session{}, false, nil
	}
	valid, err := p.Accounts.SessionValid(r.Context(), s.Sub, s.Gen)
	if err != nil || !valid {
		return session{}, false, err
	}
	return s, true, nil
}

// callback finishes the upstream login and returns a code to the client.
func (p *Provider) callback(w http.ResponseWriter, r *http.Request) {
	f, ok := p.getFlow(r)
	method := r.PathValue("method")
	if !ok || f.Target == nil || f.Target.Method != method {
		p.page(w, http.StatusBadRequest, pageData{Error: "ログインの有効期限が切れたか、別のタブで始めたログインです。ログインし直してください。"})
		return
	}
	// One budget slot for the whole upstream confirmation (Finish, the
	// stateless revoke and the canonical-host check, spec 6). The
	// callback is reachable with a made-up code, so without this it
	// would send unbounded token exchanges upstream. On refusal the
	// flow cookie is kept and nothing upstream was consumed, so
	// reloading this page retries the same login.
	release, err := p.Budget.Acquire(f.Target.APIHostOrHost())
	if err != nil {
		w.Header().Set("Retry-After", "5")
		p.page(w, http.StatusServiceUnavailable, pageData{Busy: true, Error: busyMessage})
		return
	}
	defer release()
	p.clearFlow(w) // single use, whatever happens next
	id, err := p.Upstreams[method].Finish(r.Context(), r, *f.Target, p.callbackURL(method), f.Up)
	// Give the upstream token back first, whatever Finish said (spec 3).
	revokeFailed := false
	if p.Stateless && id.Token != "" {
		if rerr := p.Upstreams[method].Revoke(r.Context(), *f.Target, id.Token); rerr != nil {
			slog.Warn("upstream revoke failed", "host", f.Target.Host, "err", rerr)
			revokeFailed = true
		}
		id.Token = ""
	}
	if errors.Is(err, ErrDenied) {
		if f.LinkSub != "" || f.ReauthSub != "" {
			// Account management flows have no downstream client to
			// redirect an error to.
			p.page(w, http.StatusForbidden, pageData{Error: "サーバーでのログインが許可されませんでした。"})
			return
		}
		redirectError(w, r, f, "access_denied", "")
		return
	}
	if err != nil {
		slog.Warn("upstream finish failed", "host", f.Target.Host, "method", method, "err", err)
		p.page(w, http.StatusBadGateway, pageData{Error: userMessage(err, "サーバーでのログインを確認できませんでした。")})
		return
	}
	if p.Canonical != nil {
		h, err := p.Canonical(r.Context(), *f.Target, id)
		if err != nil {
			slog.Warn("canonical host", "server", f.Target.APIHostOrHost(), "err", err)
			p.page(w, http.StatusBadGateway, pageData{Error: userMessage(err, "アカウントのドメインを確認できませんでした。")})
			return
		}
		// Settle the target here, the one place the canonical host is
		// known: Host becomes the canonical domain (LOCAL_DOMAIN) and
		// APIHost keeps the server the API actually lives on
		// (WEB_DOMAIN), so DB modes store api_host and later liveness
		// checks and token revokes go to the API, not the bare domain.
		// Stateless already revoked above with the pre-canonical
		// target, and sub/localpart derive from id.Host either way.
		server := f.Target.APIHostOrHost()
		id.Host = h
		f.Target.Host = h
		if strings.EqualFold(server, h) {
			f.Target.APIHost = ""
		} else {
			f.Target.APIHost = strings.ToLower(server)
		}
	}
	// Upstream confirmation is done. What follows (account linking,
	// gates, old-token revokes for a proven account) is either local or
	// needs a proven account or a fresh session, so it takes no slot.
	release()
	if f.ReauthSub != "" {
		// Step-up re-authentication (spec 5): the session must still be
		// the same person, and the account just proven must already be
		// linked to them. Success reissues the session with a fresh
		// authentication time; the operation itself is then repeated.
		if p.Auth == nil {
			p.page(w, http.StatusBadRequest, pageData{Error: "このモードでは本人確認のやり直しはできません。"})
			return
		}
		if s, ok, verr := p.validSession(r); verr != nil {
			slog.Warn("session check failed", "err", verr)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		} else if !ok || s.Sub != f.ReauthSub {
			p.page(w, http.StatusForbidden, pageData{Error: "ブリッジへのログインが切れました。ログインし直してください。"})
			return
		}
		gen, err := p.Auth.Reauth(r.Context(), f.ReauthSub, *f.Target, method, id)
		if err != nil {
			slog.Info("reauth refused", "acct", id.Acct(), "err", err)
			p.page(w, http.StatusForbidden, pageData{Error: userMessage(err, "本人確認をやり直せませんでした。紐づいているアカウントでログインしてください。")})
			return
		}
		p.setSession(w, f.ReauthSub, gen)
		http.Redirect(w, r, p.Issuer+"/account?reauth=1", http.StatusSeeOther)
		return
	}
	if f.LinkSub != "" {
		// Account linking (spec 5): the session must still be the same
		// person who started the flow, under the same generation.
		// Freshness was checked when the flow started; the flow cookie
		// itself lives 10 minutes.
		if p.Auth == nil {
			p.page(w, http.StatusBadRequest, pageData{Error: "このモードではアカウントの追加はできません。"})
			return
		}
		if s, ok, verr := p.validSession(r); verr != nil {
			slog.Warn("session check failed", "err", verr)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		} else if !ok || s.Sub != f.LinkSub {
			p.page(w, http.StatusForbidden, pageData{Error: "ブリッジへのログインが切れました。ログインし直してから追加してください。"})
			return
		}
		if err := p.Auth.Link(r.Context(), f.LinkSub, *f.Target, method, id); err != nil {
			slog.Info("link refused", "acct", id.Acct(), "err", err)
			p.page(w, http.StatusForbidden, pageData{Error: userMessage(err, "このアカウントは追加できませんでした。")})
			return
		}
		// The session's authentication time does not move: proving the
		// new account is not proof of the person the session belongs to,
		// and moving it would let a stolen session link an account and
		// then unlink the real ones inside the fresh window.
		http.Redirect(w, r, p.Issuer+"/account?linked=1", http.StatusSeeOther)
		return
	}
	sub := identity.Sub(p.SubKey, id.Host, id.ID)
	claimID, localpart := id, ""
	if p.Auth != nil {
		res, err := p.Auth.Login(r.Context(), *f.Target, method, id, false)
		if err != nil {
			slog.Info("login refused", "acct", id.Acct(), "err", err)
			p.page(w, http.StatusForbidden, pageData{Error: userMessage(err, "このアカウントではログインできません。")})
			return
		}
		if res.NeedsConfirm {
			// This login would create a new person (spec 5): ask
			// first, so someone who already has an account here
			// does not grow a second Matrix account by accident.
			// Stateless mode has no Auth and never reaches this.
			nonce := make([]byte, 16)
			if _, err := rand.Read(nonce); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			f.Pending = &pendingRegister{ID: hex.EncodeToString(nonce), Method: method, Identity: id, Token: id.Token}
			if err := p.setFlow(w, f); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			p.registerPage(w, f)
			return
		}
		sub, claimID, localpart = res.Sub, res.Identity, res.Localpart
		if p.Session {
			// A downstream login is the person authenticating upstream,
			// so the session it issues starts fresh for step-up: account
			// management right after login needs no re-authentication.
			p.setSession(w, sub, res.SessionGen)
		}
	} else if p.Gate != nil {
		if err := p.Gate(r.Context(), id, sub); err != nil {
			slog.Info("login refused", "acct", id.Acct(), "err", err)
			p.page(w, http.StatusForbidden, pageData{Error: userMessage(err, "このアカウントではログインできません。")})
			return
		}
	}
	p.issueCode(w, r, f, sub, claimID, localpart, revokeFailed)
}

// issueCode seals the authorization code and returns the browser to
// the downstream client. Shared by the callback and the register
// confirmation, which arrive here by different routes.
func (p *Provider) issueCode(w http.ResponseWriter, r *http.Request, f *flow, sub string, claimID identity.Identity, localpart string, revokeFailed bool) {
	if localpart == "" {
		localpart = p.Localpart(claimID)
	}
	c := code{
		ClientID: f.ClientID, RedirectURI: f.RedirectURI, Challenge: f.Challenge, Nonce: f.Nonce,
		Scopes: f.Scopes, Sub: sub, AuthTime: p.now().Unix(),
		UserInfo: claimID.Claims(sub, localpart, f.Scopes, p.Claims),
	}
	v, err := p.Code.Seal(codePurpose, c, CodeTTL)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	slog.Info("login", "acct", claimID.Acct(), "client", f.ClientID)
	q := url.Values{"code": {v}, "iss": {p.Issuer}}
	if f.State != "" {
		q.Set("state", f.State)
	}
	dest := addQuery(f.RedirectURI, q)
	if revokeFailed {
		// The token is already discarded; tell the user where to remove the
		// app, then continue (spec 3).
		p.notice(w, dest, f.Target.API())
		return
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func redirectError(w http.ResponseWriter, r *http.Request, f *flow, e, desc string) {
	q := url.Values{"error": {e}}
	if desc != "" {
		q.Set("error_description", desc)
	}
	if f.State != "" {
		q.Set("state", f.State)
	}
	http.Redirect(w, r, addQuery(f.RedirectURI, q), http.StatusSeeOther)
}

func addQuery(base string, q url.Values) string {
	if strings.Contains(base, "?") {
		return base + "&" + q.Encode()
	}
	return base + "?" + q.Encode()
}

func originOf(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// validChallenge: base64url of a SHA-256 digest is exactly 43 characters.
func validChallenge(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// knownScopes keeps the scopes the bridge knows, in order, once each.
func knownScopes(s string) []string {
	var out []string
	for _, sc := range strings.Fields(s) {
		if has(ScopesSupported, sc) && !has(out, sc) {
			out = append(out, sc)
		}
	}
	return out
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// busyMessage is shown when the upstream budget is full (spec 6): the
// request was refused at once without queueing and nothing was sent
// upstream, so retrying shortly is the whole remedy.
const busyMessage = "いま混み合っています。少し時間をおいて、もう一度お試しください。"

func userMessage(err error, fallback string) string {
	if errors.Is(err, budget.ErrBusy) {
		return busyMessage
	}
	var ue *UserError
	if errors.As(err, &ue) {
		return ue.Msg
	}
	return fallback
}

func (p *Provider) notice(w http.ResponseWriter, dest, server string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = noticeTmpl.Execute(w, struct{ Dest, Server, OperatorURL string }{dest, server, p.OperatorURL})
}

var noticeTmpl = template.Must(template.New("notice").Parse(`<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ログインしました</title>
<meta http-equiv="refresh" content="10;url={{.Dest}}">
<style>body{max-width:28rem}` + pageCSS + `</style>
</head><body>
<h1>ログインしました</h1>
<p>このブリッジはサーバーから受け取った連携を保持しません。自動で取り消せなかったため、気になる場合は <a href="{{.Server}}" rel="noreferrer">{{.Server}}</a> の設定にある連携アプリ一覧から削除できます。</p>
<p><a href="{{.Dest}}">続ける</a>(10秒後に自動で進みます)</p>
` + footerTmpl + `
</body></html>`))

type pageData struct {
	Form   bool
	Handle string
	Error  string
	Notice string
	Busy   bool // budget refusal on the callback: reloading retries
	// Dest is the host of the redirect_uri this login returns to,
	// shown so a person arriving from any client can tell which
	// server they are logging in to. It is the return host, which
	// for Matrix is the homeserver; the wording says 戻り先, not
	// ログイン先, because a client could register a redirect on
	// another host than the service itself.
	Dest string
	// AccountLink shows the way to /account when a bridge session
	// already exists (DB modes): the page otherwise has no entrance.
	AccountLink bool
	OperatorURL string
}

func (p *Provider) page(w http.ResponseWriter, status int, d pageData) {
	d.OperatorURL = p.OperatorURL
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, d)
}

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fediverse アカウントでログイン</title>
<style>body{max-width:28rem}
input{width:100%;box-sizing:border-box;padding:.6rem;font-size:1rem}
button{margin-top:.8rem;padding:.6rem 1.2rem;font-size:1rem}` + pageCSS + `</style></head><body>
<h1>Fediverse アカウントでログイン</h1>
{{if .Dest}}<p>戻り先: {{.Dest}}</p>{{end}}
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
{{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}
{{if .Form}}<form method="post" action="/authorize">
<label for="handle">アカウント(@user@example.com)かサーバー名</label>
<input id="handle" name="handle" value="{{.Handle}}" autocomplete="username" autofocus required>
<button type="submit">続ける</button>
</form>
{{else if .Busy}}<p>少し待って、このページを再読み込みしてください。ログインはまだ完了していません。</p>
{{else}}<p>ログインを始めたアプリに戻って、もう一度やり直してください。</p>{{end}}
<p><small>MisskeyとMastodon、そして互換APIのあるサーバーに対応しています。</small></p>
{{if .AccountLink}}<p><small><a href="/account">アカウントの紐付け管理</a></small></p>{{end}}
` + footerTmpl + `
</body></html>`))

// registerPage asks whether an existing account is being forgotten
// before a new person is created (spec 5).
func (p *Provider) registerPage(w http.ResponseWriter, f *flow) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = registerTmpl.Execute(w, struct {
		Acct, Dest, OperatorURL string
	}{f.Pending.Identity.Acct(), hostOf(f.RedirectURI), p.OperatorURL})
}

var registerTmpl = template.Must(template.New("register").Parse(`<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>既存のアカウントはありませんか？</title>
<style>body{max-width:28rem}
button{margin-top:.8rem;padding:.6rem 1.2rem;font-size:1rem}` + pageCSS + `</style></head><body>
<h1>既存のアカウントはありませんか？</h1>
{{if .Dest}}<p>戻り先: {{.Dest}}</p>{{end}}
<p>{{.Acct}} はまだ紐づいていません。このまま進むと新しいアカウントが作られます。</p>
<p><small>既にアカウントがある場合は、そちらでログインしてから紐付け管理でこのアカウントを追加すると、同じアカウントを使い続けられます。</small></p>
<form method="post" action="/register">
<button type="submit" name="action" value="existing">既存のアカウントでログインする</button>
<button type="submit" name="action" value="register">新規登録する</button>
</form>
` + footerTmpl + `
</body></html>`))

// consumePending spends a register-confirmation nonce once.
func (p *Provider) consumePending(id string) bool {
	p.consumedMu.Lock()
	defer p.consumedMu.Unlock()
	if p.consumed == nil {
		p.consumed = map[string]time.Time{}
	}
	now := p.now()
	for k, t := range p.consumed {
		if now.Sub(t) > FlowTTL {
			delete(p.consumed, k)
		}
	}
	if _, spent := p.consumed[id]; spent {
		return false
	}
	p.consumed[id] = now
	return true
}

// register answers the confirmation: create the person and continue
// downstream, or abandon creation and go back to the login form so
// the person can sign in with the account they already have (and add
// this one afterwards from /account). The proven account is not kept
// across that detour: holding it while another login happens would
// need state the bridge deliberately does not keep, and re-proving
// it from /account is one upstream round trip.
func (p *Provider) register(w http.ResponseWriter, r *http.Request) {
	if o := r.Header.Get("Origin"); o != "" && o != originOf(p.Issuer) {
		http.Error(w, "cross-origin request", http.StatusForbidden)
		return
	}
	f, ok := p.getFlow(r)
	if !ok || f.Pending == nil || f.Target == nil || p.Auth == nil {
		p.page(w, http.StatusBadRequest, pageData{Error: "ログインの有効期限が切れました。ログインし直してください。"})
		return
	}
	if !p.consumePending(f.Pending.ID) {
		p.clearFlow(w)
		p.page(w, http.StatusBadRequest, pageData{Error: "この確認は既に済んでいます。ログインし直してください。"})
		return
	}
	pending := f.Pending
	switch r.PostFormValue("action") {
	case "existing":
		// Give the proven account's token back: nothing is created
		// and nothing is kept.
		if pending.Token != "" {
			if up, ok := p.Upstreams[pending.Method]; ok {
				if err := up.Revoke(r.Context(), *f.Target, pending.Token); err != nil {
					slog.Warn("upstream revoke of declined registration failed", "host", f.Target.Host, "err", err)
				}
			}
		}
		f.Pending, f.Target, f.Up = nil, nil, nil
		if err := p.setFlow(w, f); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		p.page(w, http.StatusOK, pageData{Form: true, Dest: hostOf(f.RedirectURI),
			Notice: "既存のアカウントでログインしてください。ログイン後、アカウントの紐付け管理から今回のアカウントを追加できます。"})
	case "register":
		p.clearFlow(w)
		id := pending.Identity
		id.Token = pending.Token
		res, err := p.Auth.Login(r.Context(), *f.Target, pending.Method, id, true)
		if err != nil {
			slog.Info("register refused", "acct", id.Acct(), "err", err)
			p.page(w, http.StatusForbidden, pageData{Error: userMessage(err, "このアカウントではログインできません。")})
			return
		}
		if res.NeedsConfirm {
			// Creation was allowed, so this is a bug or a race with
			// another creation; do not loop the prompt.
			p.page(w, http.StatusForbidden, pageData{Error: "このアカウントではログインできません。"})
			return
		}
		if p.Session {
			p.setSession(w, res.Sub, res.SessionGen)
		}
		slog.Info("login", "acct", id.Acct(), "client", f.ClientID, "registered", true)
		p.issueCode(w, r, f, res.Sub, res.Identity, res.Localpart, false)
	default:
		p.page(w, http.StatusBadRequest, pageData{Error: "ログインし直してください。"})
	}
}

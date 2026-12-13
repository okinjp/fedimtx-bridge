package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/budget"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/keys"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/seal"
)

const (
	clientID = "fedi-bridge"
	secret   = "s3cret"
	redirect = "https://fediu.casa/_tuwunel/sso/callback/fedi-bridge"
	verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-padding"
)

func challenge(v string) string {
	s := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// fakeUpstream sends the browser straight back to the callback.
type fakeUpstream struct {
	id            identity.Identity
	deny          bool
	failed        error
	finishes      int
	revoked       []string
	revokeTargets []Target
	revokeErr     error
}

func (f *fakeUpstream) Revoke(_ context.Context, t Target, tok string) error {
	f.revoked = append(f.revoked, tok)
	f.revokeTargets = append(f.revokeTargets, t)
	return f.revokeErr
}

func (f *fakeUpstream) Start(_ context.Context, t Target, cb string) (string, map[string]string, error) {
	return cb + "?session=abc", map[string]string{"session": "abc"}, nil
}

func (f *fakeUpstream) Finish(_ context.Context, r *http.Request, t Target, cb string, st map[string]string) (identity.Identity, error) {
	f.finishes++
	if r.URL.Query().Get("session") != st["session"] {
		return identity.Identity{}, errors.New("session mismatch")
	}
	if f.deny {
		return identity.Identity{}, ErrDenied
	}
	if f.failed != nil {
		return identity.Identity{}, f.failed
	}
	return f.id, nil
}

type fakeResolver struct {
	host string
	err  error
}

func (f fakeResolver) Resolve(_ context.Context, in string) (Target, error) {
	if f.err != nil {
		return Target{}, f.err
	}
	if !strings.Contains(in, "@") {
		return Target{}, &UserError{Msg: "見つかりません"}
	}
	host := f.host
	if host == "" {
		host = "mi.example"
	}
	return Target{Method: "miauth", Host: host}, nil
}

type env struct {
	t   *testing.T
	srv *httptest.Server
	p   *Provider
	up  *fakeUpstream
	c   *http.Client
	now time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pemb, _ := keys.Generate()
	kp := filepath.Join(t.TempDir(), "k.pem")
	os.WriteFile(kp, pemb, 0o600)
	e := &env{t: t, now: time.Now()}
	ks, err := keys.Load([]keys.Source{{File: kp, Created: e.now.Add(-time.Hour)}})
	if err != nil {
		t.Fatal(err)
	}
	k := make([]byte, 32)
	fs, _ := seal.New(k)
	k2 := make([]byte, 32)
	k2[0] = 1
	cs, _ := seal.New(k2)
	e.up = &fakeUpstream{id: identity.Identity{Software: "misskey", Host: "mi.example", ID: "9x", Username: "okin", Name: "おき :wave:", Picture: "https://mi.example/a.png"}}
	e.p = &Provider{
		Keys:    ks,
		Clients: map[string]*Client{clientID: {ID: clientID, Secret: []byte(secret), RedirectURIs: []string{redirect}}},
		Flow:    fs.WithClock(func() time.Time { return e.now }),
		Code:    cs.WithClock(func() time.Time { return e.now }),
		SubKey:  []byte("sub-key-sub-key-sub-key-sub-key!"),
		Localpart: func(id identity.Identity) string {
			return identity.Localpart(identity.DefaultLocalpart, id.Username, id.Host)
		},
		Resolver:  fakeResolver{},
		Upstreams: map[string]Upstream{"miauth": e.up},
		Now:       func() time.Time { return e.now },
		Insecure:  true,
	}
	mux := http.NewServeMux()
	e.srv = httptest.NewServer(mux)
	e.p.Issuer = e.srv.URL
	e.p.Register(mux)
	t.Cleanup(e.srv.Close)
	jar, _ := cookiejar.New(nil)
	e.c = &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Host == "fediu.casa" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	return e
}

func (e *env) authorizeURL(mod func(url.Values)) string {
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"openid profile"}, "state": {"st"}, "nonce": {"nn"},
		"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"},
	}
	if mod != nil {
		mod(q)
	}
	return e.srv.URL + "/authorize?" + q.Encode()
}

// login runs authorize → form → upstream → callback and returns the client redirect.
func (e *env) login(handle string) *url.URL {
	e.t.Helper()
	resp, err := e.c.Get(e.authorizeURL(nil))
	if err != nil || resp.StatusCode != 200 {
		e.t.Fatalf("authorize: %v %v", err, resp)
	}
	resp.Body.Close()
	resp, err = e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {handle}})
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		e.t.Fatalf("login: %d %s", resp.StatusCode, b)
	}
	u, _ := url.Parse(resp.Header.Get("Location"))
	return u
}

func (e *env) exchange(form url.Values) (*http.Response, map[string]any) {
	resp, err := http.PostForm(e.srv.URL+"/token", form)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	return resp, m
}

func tokenForm(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "client_id": {clientID}, "client_secret": {secret},
	}
}

func TestFullFlow(t *testing.T) {
	e := newEnv(t)
	u := e.login("@okin@mi.example")
	q := u.Query()
	if q.Get("state") != "st" || q.Get("iss") != e.srv.URL || q.Get("code") == "" {
		t.Fatalf("redirect: %v", u)
	}
	resp, m := e.exchange(tokenForm(q.Get("code")))
	if resp.StatusCode != 200 || m["token_type"] != "Bearer" {
		t.Fatalf("token: %d %v", resp.StatusCode, m)
	}

	// id_token: what Tuwunel checks.
	idt, err := jwt.ParseSigned(m["id_token"].(string), []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	k, _ := e.p.Keys.Active(e.now)
	var ic idClaims
	if err := idt.Claims(&k.Private.PublicKey, &ic); err != nil {
		t.Fatal(err)
	}
	wantSub := identity.Sub(e.p.SubKey, "mi.example", "9x")
	if ic.Issuer != e.srv.URL || ic.Subject != wantSub || ic.Nonce != "nn" || ic.AZP != clientID || !ic.Audience.Contains(clientID) {
		t.Fatalf("id_token claims %+v", ic)
	}

	// userinfo
	req, _ := http.NewRequest("GET", e.srv.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+m["access_token"].(string))
	ur, err := http.DefaultClient.Do(req)
	if err != nil || ur.StatusCode != 200 {
		t.Fatalf("userinfo: %v %v", err, ur)
	}
	var ui map[string]any
	json.NewDecoder(ur.Body).Decode(&ui)
	ur.Body.Close()
	if ui["sub"] != wantSub || ui["username"] != "okin=mi.example" || ui["name"] != "おき" ||
		ui["picture"] != "https://mi.example/a.png" || ui["preferred_username"] != "okin@mi.example" {
		t.Fatalf("userinfo %v", ui)
	}

	// The flow cookie is gone: replaying the callback fails.
	resp2, _ := e.c.Get(e.srv.URL + "/callback/miauth?session=abc")
	if resp2.StatusCode != http.StatusBadRequest {
		t.Errorf("callback replay: %d", resp2.StatusCode)
	}
}

func TestTokenRejects(t *testing.T) {
	e := newEnv(t)
	code := e.login("@okin@mi.example").Query().Get("code")
	cases := map[string]func(url.Values){
		"bad verifier":   func(f url.Values) { f.Set("code_verifier", strings.Repeat("a", 50)) },
		"bad secret":     func(f url.Values) { f.Set("client_secret", "nope") },
		"bad redirect":   func(f url.Values) { f.Set("redirect_uri", redirect+"x") },
		"bad grant":      func(f url.Values) { f.Set("grant_type", "refresh_token") },
		"bad code":       func(f url.Values) { f.Set("code", code[:len(code)-3]+"AAA") },
		"no secret":      func(f url.Values) { f.Del("client_secret") },
		"unknown client": func(f url.Values) { f.Set("client_id", "other") },
	}
	for name, mod := range cases {
		f := tokenForm(code)
		mod(f)
		resp, m := e.exchange(f)
		if resp.StatusCode == 200 {
			t.Errorf("%s: accepted (%v)", name, m)
		}
	}
	e.now = e.now.Add(CodeTTL)
	if resp, _ := e.exchange(tokenForm(code)); resp.StatusCode == 200 {
		t.Error("expired code accepted")
	}
}

func TestBasicAuth(t *testing.T) {
	e := newEnv(t)
	code := e.login("@okin@mi.example").Query().Get("code")
	f := tokenForm(code)
	f.Del("client_secret")
	f.Del("client_id")
	req, _ := http.NewRequest("POST", e.srv.URL+"/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("basic: %v %v", err, resp.StatusCode)
	}
}

func TestAuthorizeErrors(t *testing.T) {
	e := newEnv(t)
	// Not redirected: unknown client or redirect.
	for _, mod := range []func(url.Values){
		func(q url.Values) { q.Set("client_id", "x") },
		func(q url.Values) { q.Set("redirect_uri", "https://evil.example/cb") },
	} {
		resp, _ := e.c.Get(e.authorizeURL(mod))
		if resp.StatusCode != 400 {
			t.Errorf("want 400 page, got %d", resp.StatusCode)
		}
	}
	// Redirected with an error.
	cases := map[string]func(url.Values){
		"invalid_request":           func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"unsupported_response_type": func(q url.Values) { q.Set("response_type", "token") },
		"invalid_scope":             func(q url.Values) { q.Set("scope", "profile") },
		"login_required":            func(q url.Values) { q.Set("prompt", "none") },
	}
	for want, mod := range cases {
		resp, _ := e.c.Get(e.authorizeURL(mod))
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusSeeOther || loc.Query().Get("error") != want || loc.Query().Get("state") != "st" {
			t.Errorf("%s: %d %v", want, resp.StatusCode, loc)
		}
	}
	// No PKCE at all.
	resp, _ := e.c.Get(e.authorizeURL(func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") }))
	if loc, _ := url.Parse(resp.Header.Get("Location")); loc.Query().Get("error") != "invalid_request" {
		t.Errorf("missing PKCE: %v", loc)
	}
}

func TestDeniedAndGate(t *testing.T) {
	e := newEnv(t)
	e.up.deny = true
	if u := e.login("@okin@mi.example"); u.Query().Get("error") != "access_denied" {
		t.Errorf("deny: %v", u)
	}
	e.up.deny = false
	e.p.Gate = func(context.Context, identity.Identity, string) error { return &UserError{Msg: "bot は不可"} }
	e.c.Get(e.authorizeURL(nil))
	resp, _ := e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@okin@mi.example"}})
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "bot は不可") {
		t.Errorf("gate: %d", resp.StatusCode)
	}
}

func TestResolverErrorShowsForm(t *testing.T) {
	e := newEnv(t)
	e.c.Get(e.authorizeURL(nil))
	resp, _ := e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"nohost"}})
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "見つかりません") || !strings.Contains(string(b), "<form") {
		t.Errorf("resolver error: %d %s", resp.StatusCode, b)
	}
}

func TestCrossOriginLoginRefused(t *testing.T) {
	e := newEnv(t)
	e.c.Get(e.authorizeURL(nil))
	req, _ := http.NewRequest("POST", e.srv.URL+"/authorize", strings.NewReader("handle=%40a%40b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	resp, _ := e.c.Do(req)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin: %d", resp.StatusCode)
	}
	// The refusal names the offending Origin so a misconfigured
	// issuer is diagnosable from the error page.
	if !strings.Contains(string(b), "https://evil.example") {
		t.Errorf("cross-origin body does not name the Origin: %s", b)
	}
	// An opaque origin ("null", sent by some browsers under a
	// no-referrer policy) is not a refusal: it reaches the form
	// handling, where the missing handle is answered with the form.
	req, _ = http.NewRequest("POST", e.srv.URL+"/authorize", strings.NewReader("handle="))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "null")
	resp, _ = e.c.Do(req)
	if resp.StatusCode == http.StatusForbidden {
		t.Errorf("Origin null refused as cross-origin")
	}
}

func TestUserinfoRejects(t *testing.T) {
	e := newEnv(t)
	code := e.login("@okin@mi.example").Query().Get("code")
	_, m := e.exchange(tokenForm(code))
	at := m["access_token"].(string)
	call := func(tok string) int {
		req, _ := http.NewRequest("GET", e.srv.URL+"/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, _ := http.DefaultClient.Do(req)
		return resp.StatusCode
	}
	if call(m["id_token"].(string)) != 401 {
		t.Error("id_token accepted as access token")
	}
	if call(at[:len(at)-4]+"AAAA") != 401 {
		t.Error("tampered token accepted")
	}
	e.now = e.now.Add(AccessTokenTTL + time.Minute)
	if call(at) != 401 {
		t.Error("expired token accepted")
	}
}

func TestStatelessRevokes(t *testing.T) {
	e := newEnv(t)
	e.p.Stateless = true
	e.up.id.Token = "upstream-token"
	if u := e.login("@okin@mi.example"); u.Query().Get("code") == "" {
		t.Fatalf("login: %v", u)
	}
	if len(e.up.revoked) != 1 || e.up.revoked[0] != "upstream-token" {
		t.Fatalf("revoked %v", e.up.revoked)
	}
	// A failed revoke still logs in, through the notice page.
	e.up.revokeErr = errors.New("boom")
	e.c.Get(e.authorizeURL(nil))
	resp, _ := e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@okin@mi.example"}})
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "連携アプリ一覧") || !strings.Contains(string(b), "code=") {
		t.Fatalf("notice: %d %s", resp.StatusCode, b)
	}
}

// With the upstream budget full, the callback is refused at once
// (503, no queueing), Finish is never called, and the flow cookie
// survives so reloading the callback retries the same login.
func TestCallbackBusyKeepsFlow(t *testing.T) {
	e := newEnv(t)
	limiter := budget.New(1, 1)
	e.p.Budget = limiter
	release, err := limiter.Acquire("mi.example")
	if err != nil {
		t.Fatal(err)
	}
	// Precondition: no slot for this host.
	if _, err := limiter.Acquire("mi.example"); !errors.Is(err, budget.ErrBusy) {
		t.Fatalf("precondition: %v", err)
	}
	resp, err := e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@okin@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("busy callback: %d %s", resp.StatusCode, b)
	}
	if !strings.Contains(string(b), "混み合っています") || !strings.Contains(string(b), "再読み込み") {
		t.Fatalf("busy page: %s", b)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After on busy callback")
	}
	if e.up.finishes != 0 {
		t.Fatalf("Finish called %d times despite refusal", e.up.finishes)
	}
	release()
	// Reloading the same callback now completes the login.
	resp, err = e.c.Get(e.srv.URL + "/callback/miauth?session=abc")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || loc.Query().Get("code") == "" {
		t.Fatalf("retry after busy: %d %v", resp.StatusCode, loc)
	}
	if e.up.finishes != 1 {
		t.Fatalf("Finish called %d times, want 1", e.up.finishes)
	}
}

// A budget refusal while resolving the handle shows the busy message
// on the form, with Retry-After.
func TestLoginBusyShowsForm(t *testing.T) {
	e := newEnv(t)
	e.p.Resolver = fakeResolver{err: budget.ErrBusy}
	resp, err := e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@okin@cold.example"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "混み合っています") || !strings.Contains(string(b), "<form") {
		t.Fatalf("busy login: %d %s", resp.StatusCode, b)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After on busy login")
	}
}

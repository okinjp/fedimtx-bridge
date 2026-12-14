package oidc

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/okinjp/fedimtx-bridge/internal/identity"
)

type fakeAuth struct {
	loginTarget Target
	linkTarget  Target
	linked      []string
	reauths     []string
	accts       []AccountInfo
	acts        []string
	// gen is the person's current session generation; bumping it in a
	// test invalidates sessions issued under the old value.
	gen int64
	// reauthErr, when set, refuses re-authentication (someone else's
	// account, say).
	reauthErr error
	// linkErr, when set, refuses linking (cooldown, conflict, policy).
	linkErr error
	// newPerson makes Login without creation allowed answer
	// NeedsConfirm, like a first-ever account in DB mode.
	newPerson bool
	creates   int
	// matrixLinks records RegisterMatrix calls as mxid:acct;
	// matrixLinkErr refuses them before any associate runs.
	// matrixExisting makes RegisterMatrix take the already-linked
	// shape (spec 11): no associate, no new person.
	matrixLinks    []string
	matrixLinkErr  error
	matrixExisting bool
}

func (f *fakeAuth) generation() int64 {
	if f.gen == 0 {
		return 1
	}
	return f.gen
}

func (f *fakeAuth) Login(_ context.Context, t Target, _ string, id identity.Identity, allowCreate bool) (AuthResult, error) {
	f.loginTarget = t
	if f.newPerson && !allowCreate {
		return AuthResult{NeedsConfirm: true}, nil
	}
	if f.newPerson && allowCreate {
		f.creates++
		f.newPerson = false
	}
	return AuthResult{Sub: "person-sub", Identity: id, Localpart: "fixed=localpart",
		SessionGen: f.generation()}, nil
}

func (f *fakeAuth) Link(_ context.Context, sub string, t Target, _ string, id identity.Identity) error {
	if f.linkErr != nil {
		return f.linkErr
	}
	f.linkTarget = t
	f.linked = append(f.linked, sub+":"+id.Acct())
	return nil
}

func (f *fakeAuth) Reauth(_ context.Context, sub string, _ Target, _ string, id identity.Identity) (int64, error) {
	f.reauths = append(f.reauths, sub+":"+id.Acct())
	if f.reauthErr != nil {
		return 0, f.reauthErr
	}
	return f.generation(), nil
}

// RegisterMatrix mirrors the real shapes: for a password-only
// account, associate first, and only a successful associate creates
// (creates counts it); for an already-linked account, neither.
func (f *fakeAuth) RegisterMatrix(_ context.Context, _ Target, _ string, id identity.Identity, mxid string, associate func(sub string) error) (AuthResult, error) {
	if f.matrixLinkErr != nil {
		return AuthResult{}, f.matrixLinkErr
	}
	if !f.matrixExisting {
		if err := associate("person-sub"); err != nil {
			return AuthResult{}, err
		}
		f.creates++
	}
	f.matrixLinks = append(f.matrixLinks, mxid+":"+id.Acct())
	return AuthResult{Sub: "person-sub", Identity: id, Localpart: "existing",
		SessionGen: f.generation()}, nil
}

func (f *fakeAuth) SessionValid(_ context.Context, sub string, gen int64) (bool, error) {
	return sub == "person-sub" && gen == f.generation(), nil
}

func (f *fakeAuth) Accounts(_ context.Context, _ string) ([]AccountInfo, error) { return f.accts, nil }
func (f *fakeAuth) Unlink(_ context.Context, _, host, id string) error {
	f.acts = append(f.acts, "unlink:"+host+"/"+id)
	return nil
}
func (f *fakeAuth) SetPrimary(_ context.Context, _, host, id string) error {
	f.acts = append(f.acts, "primary:"+host+"/"+id)
	return nil
}
func (f *fakeAuth) Withdraw(_ context.Context, _ string) error {
	f.acts = append(f.acts, "withdraw")
	return nil
}

func TestDBFlowSessionAndAccountPage(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{accts: []AccountInfo{
		{Host: "mi.example", ID: "9x", Acct: "alice@mi.example", Software: "misskey", Primary: true},
		{Host: "m.example", ID: "5", Acct: "alice@m.example", Software: "mastodon"},
	}}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"

	// No session yet: /account refuses.
	resp, err := e.c.Get(e.srv.URL + "/account")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("account without session: %v %v", resp, err)
	}
	resp.Body.Close()

	// Login page: no liveness-check explanation (2026-12-12 UI
	// decision: keeping the link is ordinary behaviour, not explained
	// here), and no /account entrance before a session exists.
	resp, err = e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "定期的に確認") {
		t.Error("login page still mentions liveness check")
	}
	if strings.Contains(string(body), "アカウントの紐付け管理") {
		t.Error("login page shows /account entrance without a session")
	}

	// Full login: sub and localpart come from the authenticator, the
	// upstream token is NOT revoked (DB mode keeps it), session is set.
	u := e.login("@alice@mi.example")
	if len(e.up.revoked) != 0 {
		t.Errorf("DB mode revoked the kept token: %v", e.up.revoked)
	}
	_, m := e.exchange(tokenForm(u.Query().Get("code")))
	req, _ := http.NewRequest("GET", e.srv.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+m["access_token"].(string))
	ur, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	ub, _ := io.ReadAll(ur.Body)
	ur.Body.Close()
	if !strings.Contains(string(ub), `"sub":"person-sub"`) || !strings.Contains(string(ub), `"username":"fixed=localpart"`) {
		t.Errorf("userinfo: %s", ub)
	}

	// With a session, the login page offers the /account entrance.
	resp, err = e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "アカウントの紐付け管理") {
		t.Error("login page has no /account entrance with a session")
	}

	// Account page now opens with the session cookie.
	resp, err = e.c.Get(e.srv.URL + "/account")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("account page: %v %v", resp, err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "alice@mi.example") || !strings.Contains(string(body), "主アカウント") {
		t.Errorf("account page body: %s", body)
	}

	// Link another account: POST starts upstream, callback links and
	// returns to /account.
	resp, err = e.c.PostForm(e.srv.URL+"/account/link", url.Values{"handle": {"@alice@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(fa.linked) != 1 || fa.linked[0] != "person-sub:alice@mi.example" {
		t.Errorf("linked: %v (body %s)", fa.linked, body)
	}
	if !strings.Contains(string(body), "アカウントを追加しました") {
		t.Errorf("link notice missing: %s", body)
	}

	// Primary + unlink actions reach the manager.
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/account/primary", url.Values{"host": {"m.example"}, "id": {"5"}}},
		{"/account/unlink", url.Values{"host": {"m.example"}, "id": {"5"}}},
	} {
		path, form := tc.path, tc.form
		resp, err = e.c.PostForm(e.srv.URL+path, form)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", path, resp, err)
		}
		resp.Body.Close()
	}
	if strings.Join(fa.acts, ",") != "primary:m.example/5,unlink:m.example/5" {
		t.Errorf("actions: %v", fa.acts)
	}

	// Withdraw needs the confirm checkbox, then clears the session.
	resp, err = e.c.PostForm(e.srv.URL+"/account/withdraw", url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(fa.acts) != 2 {
		t.Errorf("withdraw without confirm ran: %v", fa.acts)
	}
	resp, err = e.c.PostForm(e.srv.URL+"/account/withdraw", url.Values{"confirm": {"yes"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = e.c.Get(e.srv.URL + "/account")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("account after withdraw: %v %v", resp, err)
	}
	resp.Body.Close()
}

// Canonical host != server (Mastodon LOCAL_DOMAIN vs WEB_DOMAIN): the
// target handed to DB mode carries Host=canonical and APIHost=server, so
// api_host is stored; stateless keeps revoking against the server before
// canonicalisation and derives sub/localpart from the canonical host.
func TestCanonicalDifferentFromServer(t *testing.T) {
	setup := func(e *env) {
		e.p.Resolver = fakeResolver{host: "web.example"}
		e.up.id = identity.Identity{Software: "mastodon", Host: "web.example", ID: "5",
			Username: "Alice", Token: "upstream-token"}
		e.p.Canonical = func(context.Context, Target, identity.Identity) (string, error) {
			return "local.example", nil
		}
	}

	// DB mode: target is settled at the canonical point.
	e := newEnv(t)
	setup(e)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	if u := e.login("@Alice@local.example"); u.Query().Get("code") == "" {
		t.Fatalf("db login: %v", u)
	}
	if fa.loginTarget.Host != "local.example" || fa.loginTarget.APIHost != "web.example" {
		t.Errorf("db target: %+v, want Host=local.example APIHost=web.example", fa.loginTarget)
	}

	// Stateless: revoke still goes to the server, claims are unchanged
	// in shape — sub/localpart from the canonical host, username case kept.
	e2 := newEnv(t)
	setup(e2)
	e2.p.Stateless = true
	u := e2.login("@Alice@local.example")
	if len(e2.up.revokeTargets) != 1 || e2.up.revokeTargets[0].APIHostOrHost() != "web.example" {
		t.Errorf("stateless revoke target: %+v", e2.up.revokeTargets)
	}
	_, m := e2.exchange(tokenForm(u.Query().Get("code")))
	req, _ := http.NewRequest("GET", e2.srv.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+m["access_token"].(string))
	ur, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	ub, _ := io.ReadAll(ur.Body)
	ur.Body.Close()
	wantSub := identity.Sub(e2.p.SubKey, "local.example", "5")
	for _, want := range []string{`"sub":"` + wantSub + `"`, `"username":"alice=local.example"`,
		`"nickname":"Alice"`, `"preferred_username":"Alice@local.example"`} {
		if !strings.Contains(string(ub), want) {
			t.Errorf("userinfo missing %s: %s", want, ub)
		}
	}
}

// Step-up (spec 5): linking needs the person's own last upstream
// authentication within 60 minutes, unlinking and withdrawal within
// 15. The downstream login that issued the session counts, so account
// management right after login needs no re-authentication. Past the
// window the operation is refused and re-authentication with a linked
// account refreshes the session; someone else's account does not.
func TestStepUpBoundaries(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{accts: []AccountInfo{
		{Host: "mi.example", ID: "9x", Acct: "alice@mi.example", Software: "misskey", Primary: true},
		{Host: "m.example", ID: "5", Acct: "alice@m.example", Software: "mastodon"},
	}}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.login("@alice@mi.example")
	loginAt := e.now

	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		resp, err := e.c.PostForm(e.srv.URL+path, form)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	unlink := url.Values{"host": {"m.example"}, "id": {"5"}}

	// Exactly 15 minutes after login: unlink still passes.
	e.now = loginAt.Add(15 * time.Minute)
	if code, body := post("/account/unlink", unlink); code != 200 ||
		!strings.Contains(body, "アカウントを外しました") {
		t.Fatalf("unlink at 15m: %d %s", code, body)
	}
	// One second past: unlink and withdraw are refused, primary is not
	// destructive and still passes.
	e.now = loginAt.Add(15*time.Minute + time.Second)
	acts := len(fa.acts)
	if code, body := post("/account/unlink", unlink); code != 200 ||
		!strings.Contains(body, "本人確認のやり直し") || len(fa.acts) != acts {
		t.Fatalf("unlink past 15m: %d acts=%v body=%s", code, fa.acts, body)
	}
	if code, body := post("/account/withdraw", url.Values{"confirm": {"yes"}}); code != 200 ||
		!strings.Contains(body, "本人確認のやり直し") || len(fa.acts) != acts {
		t.Fatalf("withdraw past 15m: %d acts=%v body=%s", code, fa.acts, body)
	}
	if code, _ := post("/account/primary", unlink); code != 200 || len(fa.acts) != acts+1 {
		t.Fatalf("primary past 15m: %d acts=%v", code, fa.acts)
	}

	// Linking has the longer window: exactly 60 minutes passes, one
	// second past is refused before any upstream flow starts.
	e.now = loginAt.Add(60 * time.Minute)
	if code, body := post("/account/link", url.Values{"handle": {"@alice@mi.example"}}); code != 200 ||
		len(fa.linked) != 1 {
		t.Fatalf("link at 60m: %d linked=%v body=%s", code, fa.linked, body)
	}
	e.now = loginAt.Add(60*time.Minute + time.Second)
	if code, body := post("/account/link", url.Values{"handle": {"@alice@mi.example"}}); code != 200 ||
		!strings.Contains(body, "本人確認のやり直し") || len(fa.linked) != 1 {
		t.Fatalf("link past 60m: %d linked=%v body=%s", code, fa.linked, body)
	}

	// Re-authenticating as someone else does not refresh the session:
	// unlink stays refused afterwards.
	fa.reauthErr = &UserError{Msg: "紐づいているアカウントで本人確認してください。"}
	if code, body := post("/account/reauth", url.Values{"handle": {"@alice@mi.example"}}); code != http.StatusForbidden ||
		!strings.Contains(body, "紐づいているアカウント") {
		t.Fatalf("reauth as someone else: %d %s", code, body)
	}
	acts = len(fa.acts)
	if _, body := post("/account/unlink", unlink); !strings.Contains(body, "本人確認のやり直し") ||
		len(fa.acts) != acts {
		t.Fatalf("unlink after refused reauth: acts=%v body=%s", fa.acts, body)
	}

	// Re-authenticating with a linked account refreshes the session:
	// unlink passes again, and the window runs from the reauth.
	fa.reauthErr = nil
	reauthAt := e.now
	if code, body := post("/account/reauth", url.Values{"handle": {"@alice@mi.example"}}); code != 200 ||
		!strings.Contains(body, "本人確認をやり直しました") {
		t.Fatalf("reauth: %d %s", code, body)
	}
	if code, body := post("/account/unlink", unlink); code != 200 ||
		!strings.Contains(body, "アカウントを外しました") {
		t.Fatalf("unlink after reauth: %d %s", code, body)
	}
	e.now = reauthAt.Add(15*time.Minute + time.Second)
	acts = len(fa.acts)
	if _, body := post("/account/unlink", unlink); !strings.Contains(body, "本人確認のやり直し") ||
		len(fa.acts) != acts {
		t.Fatalf("unlink past reauth window: acts=%v body=%s", fa.acts, body)
	}
}

// A generation bump invalidates the session at once, long before its
// 30 days run out (spec 5): this is what stops a stolen cookie, and
// what keeps a pre-withdrawal session from reviving after the person
// re-registers.
func TestSessionGenerationInvalidates(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{accts: []AccountInfo{
		{Host: "mi.example", ID: "9x", Acct: "alice@mi.example", Software: "misskey", Primary: true},
	}}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.login("@alice@mi.example")
	resp, err := e.c.Get(e.srv.URL + "/account")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("account before bump: %v %v", resp, err)
	}
	resp.Body.Close()
	// Precondition: the session really is the current generation.
	if ok, _ := fa.SessionValid(context.Background(), "person-sub", 1); !ok {
		t.Fatal("precondition: generation 1 not valid")
	}
	fa.gen = 2
	resp, err = e.c.Get(e.srv.URL + "/account")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("account after bump: %v %v", resp, err)
	}
	resp.Body.Close()
	resp, err = e.c.PostForm(e.srv.URL+"/account/unlink",
		url.Values{"host": {"mi.example"}, "id": {"9x"}})
	if err != nil || resp.StatusCode != http.StatusForbidden || len(fa.acts) != 0 {
		t.Fatalf("unlink after bump: %v %v acts=%v", resp, err, fa.acts)
	}
	resp.Body.Close()
}

// A session issued before step-up existed carries no authentication
// time: it may still view the account page, but destructive operations
// always ask for re-authentication.
func TestSessionWithoutAuthTimeNeedsReauth(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{accts: []AccountInfo{
		{Host: "mi.example", ID: "9x", Acct: "alice@mi.example", Software: "misskey", Primary: true},
		{Host: "m.example", ID: "5", Acct: "alice@m.example", Software: "mastodon"},
	}}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	v, err := e.p.Flow.Seal(sessionPurpose, session{Sub: "person-sub", Gen: 1}, SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", e.srv.URL+"/account/unlink",
		strings.NewReader(url.Values{"host": {"m.example"}, "id": {"5"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "fmb-session", Value: v})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "本人確認のやり直し") ||
		len(fa.acts) != 0 {
		t.Fatalf("unlink with auth-less session: %d acts=%v body=%s", resp.StatusCode, fa.acts, body)
	}
}

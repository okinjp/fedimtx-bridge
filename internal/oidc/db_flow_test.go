package oidc

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
)

type fakeAuth struct {
	loginTarget Target
	linkTarget  Target
	linked      []string
	accts       []AccountInfo
	acts        []string
}

func (f *fakeAuth) Login(_ context.Context, t Target, _ string, id identity.Identity) (AuthResult, error) {
	f.loginTarget = t
	return AuthResult{Sub: "person-sub", Identity: id, Localpart: "fixed=localpart"}, nil
}

func (f *fakeAuth) Link(_ context.Context, sub string, t Target, _ string, id identity.Identity) error {
	f.linkTarget = t
	f.linked = append(f.linked, sub+":"+id.Acct())
	return nil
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
		{Host: "mi.example", ID: "9x", Acct: "okin@mi.example", Software: "misskey", Primary: true},
		{Host: "m.example", ID: "5", Acct: "okin@m.example", Software: "mastodon"},
	}}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"

	// No session yet: /account refuses.
	resp, err := e.c.Get(e.srv.URL + "/account")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("account without session: %v %v", resp, err)
	}
	resp.Body.Close()

	// Login page mentions the periodic check in DB mode.
	resp, err = e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "定期的に確認") {
		t.Error("login page does not mention liveness check")
	}

	// Full login: sub and localpart come from the authenticator, the
	// upstream token is NOT revoked (DB mode keeps it), session is set.
	u := e.login("@okin@mi.example")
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

	// Account page now opens with the session cookie.
	resp, err = e.c.Get(e.srv.URL + "/account")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("account page: %v %v", resp, err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "okin@mi.example") || !strings.Contains(string(body), "主アカウント") {
		t.Errorf("account page body: %s", body)
	}

	// Link another account: POST starts upstream, callback links and
	// returns to /account.
	resp, err = e.c.PostForm(e.srv.URL+"/account/link", url.Values{"handle": {"@okin@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(fa.linked) != 1 || fa.linked[0] != "person-sub:okin@mi.example" {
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
			Username: "Okin", Token: "upstream-token"}
		e.p.Canonical = func(context.Context, Target, identity.Identity) (string, error) {
			return "local.example", nil
		}
	}

	// DB mode: target is settled at the canonical point.
	e := newEnv(t)
	setup(e)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	if u := e.login("@Okin@local.example"); u.Query().Get("code") == "" {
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
	u := e2.login("@Okin@local.example")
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
	for _, want := range []string{`"sub":"` + wantSub + `"`, `"username":"okin=local.example"`,
		`"nickname":"Okin"`, `"preferred_username":"Okin@local.example"`} {
		if !strings.Contains(string(ub), want) {
			t.Errorf("userinfo missing %s: %s", want, ub)
		}
	}
}

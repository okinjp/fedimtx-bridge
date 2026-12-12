package oidc

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// toPrompt runs a DB-mode login for a brand-new account up to the
// register confirmation and returns its body. The precondition is
// asserted here: the prompt really is the confirmation page, so a
// regression that skips it fails in the helper, not downstream.
func toPrompt(t *testing.T, e *env, fa *fakeAuth) string {
	t.Helper()
	fa.newPerson = true
	resp, err := e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@okin@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "既存のアカウントはありませんか？") {
		t.Fatalf("expected register confirmation, got %d %s", resp.StatusCode, b)
	}
	if fa.creates != 0 {
		t.Fatalf("person created before confirmation: %d", fa.creates)
	}
	return string(b)
}

func TestRegisterConfirmCreatesAndReturnsDownstream(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"
	body := toPrompt(t, e, fa)
	for _, want := range []string{"okin@mi.example", "新規登録する", "既存のアカウントでログインする", "戻り先: fediu.casa"} {
		if !strings.Contains(body, want) {
			t.Errorf("confirmation page missing %q", want)
		}
	}
	// Keep the flow cookie to replay after confirming: a double
	// submit must not create again or issue a second code.
	u, _ := url.Parse(e.srv.URL)
	var flowCookie *http.Cookie
	for _, c := range e.c.Jar.Cookies(u) {
		if strings.Contains(c.Name, "flow") {
			flowCookie = c
		}
	}
	if flowCookie == nil {
		t.Fatal("no flow cookie at confirmation")
	}
	resp, err := e.c.PostForm(e.srv.URL+"/register", url.Values{"action": {"register"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("confirm: %d %s", resp.StatusCode, b)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("code") == "" {
		t.Fatalf("confirm did not return a code: %s", loc)
	}
	if fa.creates != 1 {
		t.Fatalf("creates = %d, want 1", fa.creates)
	}
	// Replay the same cookie: refused, no second creation.
	req, _ := http.NewRequest("POST", e.srv.URL+"/register",
		strings.NewReader(url.Values{"action": {"register"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(flowCookie)
	replay, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Body.Close()
	rb, _ := io.ReadAll(replay.Body)
	if replay.StatusCode == http.StatusSeeOther || strings.Contains(string(rb), "code=") {
		t.Fatalf("replay issued another code: %d %s", replay.StatusCode, rb)
	}
	if fa.creates != 1 {
		t.Fatalf("replay created again: %d", fa.creates)
	}
}

func TestRegisterDeclineCreatesNothingAndReturnsToLogin(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"
	toPrompt(t, e, fa)
	resp, err := e.c.PostForm(e.srv.URL+"/register", url.Values{"action": {"existing"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "既存のアカウントでログインしてください") {
		t.Fatalf("decline: %d %s", resp.StatusCode, b)
	}
	if fa.creates != 0 {
		t.Fatalf("decline created a person: %d", fa.creates)
	}
	if len(e.up.revoked) != 1 || e.up.revoked[0] != "upstream-token" {
		t.Fatalf("declined token not given back: %v", e.up.revoked)
	}
	// The same downstream flow continues: signing in with the
	// existing account completes without another prompt.
	fa.newPerson = false
	resp2, err := e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@okin@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusSeeOther {
		b2, _ := io.ReadAll(resp2.Body)
		t.Fatalf("existing login after decline: %d %s", resp2.StatusCode, b2)
	}
}

func TestRegisterPromptOnlyForNewPersonInDBMode(t *testing.T) {
	// Existing person: straight through, no prompt.
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	u := e.login("@okin@mi.example")
	if u.Query().Get("code") == "" {
		t.Fatalf("existing login did not return a code: %s", u)
	}
	// Stateless: no person exists to protect, no prompt either.
	e2 := newEnv(t)
	e2.p.Stateless = true
	u2 := e2.login("@okin@mi.example")
	if u2.Query().Get("code") == "" {
		t.Fatalf("stateless login did not return a code: %s", u2)
	}
}

package oidc

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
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
	resp, err = e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@alice@mi.example"}})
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
	for _, want := range []string{"alice@mi.example", "新規登録する", "既存のアカウントでログインする", "戻り先: example.org"} {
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

// toLinkPrompt runs the detour: new account, register prompt,
// "existing account", then signing in with a different, existing
// account, up to the link question. The precondition is asserted:
// the link question really is shown and nothing was created or
// linked yet, so a regression that links silently or drops the
// held account fails here.
func toLinkPrompt(t *testing.T, e *env, fa *fakeAuth) string {
	t.Helper()
	toPrompt(t, e, fa)
	resp, err := e.c.PostForm(e.srv.URL+"/register", url.Values{"action": {"existing"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "既存のアカウントでログインしてください") {
		t.Fatalf("existing choice: %d %s", resp.StatusCode, b)
	}
	if fa.creates != 0 || len(fa.linked) != 0 {
		t.Fatalf("created or linked before existing login: creates=%d linked=%v", fa.creates, fa.linked)
	}
	if len(e.up.revoked) != 0 {
		t.Fatalf("held token given back before existing login: %v", e.up.revoked)
	}
	// Sign in with the existing account (a different upstream
	// account, already a person).
	fa.newPerson = false
	e.up.id.ID, e.up.id.Username = "old1", "oldokin"
	e.up.id.Token = "existing-token"
	resp2, err := e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@oldalice@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	b2, _ := io.ReadAll(resp2.Body)
	want := "alice@mi.example を @fixed=localpart に紐付けますか？"
	if e.p.MatrixServerName != "" {
		want = "alice@mi.example を @fixed=localpart:" + e.p.MatrixServerName + " に紐付けますか？"
	}
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(b2), want) || strings.Contains(string(b2), "このアカウントに紐付け") {
		t.Fatalf("expected link question, got %d %s", resp2.StatusCode, b2)
	}
	if len(fa.linked) != 0 {
		t.Fatalf("linked silently before consent: %v", fa.linked)
	}
	return string(b2)
}

func TestPendingLinkConsentLinksAndReturnsDownstream(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"
	toLinkPrompt(t, e, fa)
	// Keep the flow cookie to replay after answering.
	u, _ := url.Parse(e.srv.URL)
	var flowCookie *http.Cookie
	for _, c := range e.c.Jar.Cookies(u) {
		if strings.Contains(c.Name, "flow") {
			flowCookie = c
		}
	}
	if flowCookie == nil {
		t.Fatal("no flow cookie at link question")
	}
	resp, err := e.c.PostForm(e.srv.URL+"/pending-link", url.Values{"action": {"link"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("link answer: %d %s", resp.StatusCode, b)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("code") == "" {
		t.Fatalf("link answer did not return a code: %s", loc)
	}
	if len(fa.linked) != 1 || fa.linked[0] != "person-sub:alice@mi.example" {
		t.Fatalf("linked = %v", fa.linked)
	}
	if len(e.up.revoked) != 0 {
		t.Fatalf("linked token given back: %v", e.up.revoked)
	}
	// Replay: no second link, no second code.
	req, _ := http.NewRequest("POST", e.srv.URL+"/pending-link",
		strings.NewReader(url.Values{"action": {"link"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(flowCookie)
	for _, c := range e.c.Jar.Cookies(u) {
		if strings.Contains(c.Name, "session") {
			req.AddCookie(c)
		}
	}
	replay, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Body.Close()
	rb, _ := io.ReadAll(replay.Body)
	if replay.StatusCode == http.StatusSeeOther || strings.Contains(string(rb), "code=") {
		t.Fatalf("replay issued another code: %d %s", replay.StatusCode, rb)
	}
	if len(fa.linked) != 1 {
		t.Fatalf("replay linked again: %v", fa.linked)
	}
}

func TestPendingLinkDeclineReturnsDownstreamWithoutLinking(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"
	toLinkPrompt(t, e, fa)
	resp, err := e.c.PostForm(e.srv.URL+"/pending-link", url.Values{"action": {"skip"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("skip answer: %d %s", resp.StatusCode, b)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("code") == "" {
		t.Fatalf("skip did not return a code: %s", loc)
	}
	if len(fa.linked) != 0 {
		t.Fatalf("declined but linked: %v", fa.linked)
	}
	if len(e.up.revoked) != 1 || e.up.revoked[0] != "upstream-token" {
		t.Fatalf("declined held token not given back: %v", e.up.revoked)
	}
}

func TestPendingLinkRefusalOffersOnlyDownstream(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{linkErr: &UserError{Msg: "このアカウントは既に別の利用者に紐づいています。"}}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"
	toLinkPrompt(t, e, fa)
	resp, err := e.c.PostForm(e.srv.URL+"/pending-link", url.Values{"action": {"link"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "既に別の利用者") {
		t.Fatalf("link refusal: %d %s", resp.StatusCode, b)
	}
	if len(e.up.revoked) != 1 || e.up.revoked[0] != "upstream-token" {
		t.Fatalf("refused held token not given back: %v", e.up.revoked)
	}
	resp2, err := e.c.PostForm(e.srv.URL+"/pending-link", url.Values{"action": {"skip"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	loc, _ := url.Parse(resp2.Header.Get("Location"))
	if resp2.StatusCode != http.StatusSeeOther || loc.Query().Get("code") == "" {
		t.Fatalf("continue after refusal: %d %s", resp2.StatusCode, loc)
	}
}

func TestPendingLinkDroppedWhenExistingLoginDenied(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"
	toPrompt(t, e, fa)
	resp, err := e.c.PostForm(e.srv.URL+"/register", url.Values{"action": {"existing"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	e.up.deny = true
	resp2, err := e.c.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@oldalice@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if len(fa.linked) != 0 {
		t.Fatalf("linked after denied login: %v", fa.linked)
	}
	if len(e.up.revoked) != 1 || e.up.revoked[0] != "upstream-token" {
		t.Fatalf("held token not given back after denial: %v", e.up.revoked)
	}
}

func TestPendingLinkExpiresDuringExistingLogin(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.up.id.Token = "upstream-token"
	toPrompt(t, e, fa)
	resp, err := e.c.PostForm(e.srv.URL+"/register", url.Values{"action": {"existing"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// Start the existing login inside the hold window (the flow
	// cookie is resealed then), and let the deadline pass before
	// the callback: the deadline, not the cookie, must drop it.
	e.now = e.now.Add(FlowTTL - time.Minute)
	fa.newPerson = false
	e.up.id.ID, e.up.id.Username = "old1", "oldokin"
	e.up.id.Token = "existing-token"
	noFollow := &http.Client{Jar: e.c.Jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	start, err := noFollow.PostForm(e.srv.URL+"/authorize", url.Values{"handle": {"@oldalice@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	cb := start.Header.Get("Location")
	start.Body.Close()
	if cb == "" {
		t.Fatal("existing login did not go upstream")
	}
	e.now = e.now.Add(2 * time.Minute)
	resp2, err := noFollow.Get(cb)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp2.Body)
		t.Fatalf("existing login after hold expiry: %d %s", resp2.StatusCode, b)
	}
	loc, _ := url.Parse(resp2.Header.Get("Location"))
	if loc.Query().Get("code") == "" {
		t.Fatalf("no code after hold expiry: %s", loc)
	}
	if len(fa.linked) != 0 {
		t.Fatalf("linked after hold expiry: %v", fa.linked)
	}
	if len(e.up.revoked) != 1 || e.up.revoked[0] != "upstream-token" {
		t.Fatalf("expired held token not given back: %v", e.up.revoked)
	}
}

func TestRegisterPromptOnlyForNewPersonInDBMode(t *testing.T) {
	// Existing person: straight through, no prompt.
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	u := e.login("@alice@mi.example")
	if u.Query().Get("code") == "" {
		t.Fatalf("existing login did not return a code: %s", u)
	}
	// Stateless: no person exists to protect, no prompt either.
	e2 := newEnv(t)
	e2.p.Stateless = true
	u2 := e2.login("@alice@mi.example")
	if u2.Query().Get("code") == "" {
		t.Fatalf("stateless login did not return a code: %s", u2)
	}
}

// The link question names the existing person's Matrix account:
// @localpart:server_name when configured (the helper asserts the
// @localpart-only form otherwise, and that the ambiguous wording is
// gone either way).
func TestPendingLinkQuestionNamesMatrixAccount(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.p.MatrixServerName = "example.org"
	e.up.id.Token = "upstream-token"
	toLinkPrompt(t, e, fa)
}

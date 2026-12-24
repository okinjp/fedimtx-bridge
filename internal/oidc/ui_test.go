package oidc

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The login page shows where the login returns to, the short support
// line, the operator link when configured, and follows the reader's
// colour scheme (2026-12-12 UI decisions).
func TestLoginPageUI(t *testing.T) {
	e := newEnv(t)
	e.p.OperatorURL = "https://operator.example.invalid/about"
	resp, err := e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// no-transform stops Cloudflare's email obfuscation from
	// masking @user@host account names (and the form's example)
	// as [email protected].
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-transform") {
		t.Errorf("Cache-Control %q, want no-transform", cc)
	}
	s := string(body)
	for _, want := range []string{
		"戻り先: example.org",
		"MisskeyとMastodon、そして互換APIのあるサーバーに対応しています。",
		`<a href="https://operator.example.invalid/about" rel="noreferrer">運用者情報</a>`,
		"prefers-color-scheme:dark",
		"color-scheme:light dark",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("login page missing %q", want)
		}
	}
	for _, gone := range []string{"定期的に確認", "連携を保持します", "お使いのサーバーでログインを確認"} {
		if strings.Contains(s, gone) {
			t.Errorf("login page still has %q", gone)
		}
	}
}

// Without operator_url there is no footer link anywhere.
func TestNoOperatorLinkWhenUnset(t *testing.T) {
	e := newEnv(t)
	resp, err := e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "運用者情報") {
		t.Error("operator link shown without configuration")
	}
	// Error pages carry it too when configured.
	e.p.OperatorURL = "https://operator.example.invalid/"
	resp, err = e.c.Get(e.srv.URL + "/authorize?client_id=nope")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "運用者情報") {
		t.Errorf("error page: %d %s", resp.StatusCode, body)
	}
}

// Recommended servers render as one-tap shortcuts that submit the
// host, and the (empty) browser-history skeleton plus its script are
// on the page; without configuration there is no shortcut section.
func TestLoginPageRecommendedAndHistory(t *testing.T) {
	e := newEnv(t)
	e.p.Recommended = []Recommended{
		{Host: "el.example.org", Name: "エリすず"},
		{Host: "mi.example"},
	}
	resp, err := e.c.Get(e.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("CSP %q, want script-src 'self' for the history script", csp)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s := string(body)
	for _, want := range []string{
		"おすすめのサーバー",
		`value="el.example.org"`,
		"エリすず",
		`value="mi.example"`,
		"で進む",
		`id="history"`,
		`id="hist-main"`,
		`id="hist-more"`,
		`id="hist-toggle"`,
		`<script src="/history.js" defer></script>`,
		// The fold toggle carries class "more" (display:block), which
		// would override the hidden attribute and show a negative
		// count at <=3 entries; the stylesheet must pin hidden down.
		`[hidden]{display:none!important}`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("login page missing %q", want)
		}
	}

	e2 := newEnv(t)
	resp, err = e2.c.Get(e2.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "おすすめのサーバー") {
		t.Error("recommended section shown without configuration")
	}

	resp, err = e.c.Get(e.srv.URL + "/history.js")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "fedimtx-history-v1") {
		t.Errorf("history.js: %d, missing storage key", resp.StatusCode)
	}
}

// A successful login leaves the account in the fmb-last cookie for the
// browser's own history; a refused upstream login leaves nothing.
func TestLoginHistoryMarkerOnlyOnSuccess(t *testing.T) {
	e := newEnv(t)
	e.login("@alice@mi.example")
	u, _ := url.Parse(e.srv.URL)
	found := ""
	for _, c := range e.c.Jar.Cookies(u) {
		if c.Name == lastLoginCookie {
			found = c.Value
		}
	}
	if v, err := url.QueryUnescape(found); err != nil || v != "@alice@mi.example" {
		t.Errorf("marker cookie = %q, want @alice@mi.example", found)
	}

	e2 := newEnv(t)
	e2.up.deny = true
	resp, err := e2.c.Get(e2.authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = e2.c.PostForm(e2.srv.URL+"/authorize", url.Values{"handle": {"@alice@mi.example"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range e2.c.Jar.Cookies(u) {
		if c.Name == lastLoginCookie {
			t.Error("marker cookie set on a refused login")
		}
	}
}

// Account page wording after the 2026-12-12 cuts.
func TestAccountPageWording(t *testing.T) {
	e := newEnv(t)
	fa := &fakeAuth{accts: []AccountInfo{
		{Host: "mi.example", ID: "9x", Acct: "alice@mi.example", Software: "misskey", Primary: true},
	}}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.p.OperatorURL = "https://operator.example.invalid/"
	e.up.id.Token = "upstream-token"
	e.login("@alice@mi.example")
	resp, err := e.c.Get(e.srv.URL + "/account")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s := string(body)
	for _, want := range []string{
		"直近の認証記録によっては、先に既存のアカウントでのログインを求めることがあります。",
		"保持している連携を取り消し、ブリッジのデータを削除します。Matrix のアカウント自体は残ります。",
		"運用者情報",
		"prefers-color-scheme:dark",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("account page missing %q", want)
		}
	}
	for _, gone := range []string{"両方を操作できることが確認できたときだけ", "本人確認が新しいうちだけできます"} {
		if strings.Contains(s, gone) {
			t.Errorf("account page still has %q", gone)
		}
	}
}

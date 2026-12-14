package oidc

import (
	"io"
	"net/http"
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

package oidc

import (
	_ "embed"
	"net/http"
	"net/url"
	"time"

	"github.com/okinjp/fedimtx-bridge/internal/identity"
)

// The login page's history script. It is served by the bridge itself so
// the pages' CSP can keep script-src 'self' with no inline script.
//
//go:embed history.js
var historyJSBody []byte

func (p *Provider) historyJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(historyJSBody)
}

// lastLoginCookie is the marker a successful login leaves for the
// browser (spec 10): it carries only the account that just logged in
// (@user@host, a public handle), is readable by the login page's own
// script, and that script deletes it as soon as it has moved the value
// into the browser's local history. It is not a credential and is
// never read back by the server.
const lastLoginCookie = "fmb-last"

func (p *Provider) setLastLogin(w http.ResponseWriter, id identity.Identity) {
	acct := id.Acct()
	if id.Username == "" || id.Host == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: lastLoginCookie, Value: url.QueryEscape("@" + acct), Path: "/",
		MaxAge: int((30 * 24 * time.Hour).Seconds()),
		Secure: !p.Insecure, SameSite: http.SameSiteLaxMode,
	})
}

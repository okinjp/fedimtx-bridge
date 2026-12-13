package oidc

import (
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"strings"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/budget"
)

// The /account page (DB modes): list linked accounts, link another one
// (spec 5: only while logged in to the bridge), unlink, choose the
// primary, withdraw. Every action is a same-origin POST; the session
// cookie is SameSite=Lax and the Origin header is checked when present.
//
// The session alone is not enough for the destructive operations: a
// stolen session cookie must not be able to unlink the real accounts
// or withdraw the person. Linking requires the person's own last
// upstream authentication to be within the link window, unlinking and
// withdrawal within the shorter destructive window; past that, the
// person re-authenticates with an already-linked account first
// (step-up, spec 5) and then repeats the operation.

type accountPageData struct {
	Accounts []AccountInfo
	Notice   string
	Error    string
	// Reauth shows the re-authentication form: the last operation was
	// refused because the session's authentication was not fresh.
	Reauth      bool
	OperatorURL string
}

func (p *Provider) registerAccount(mux *http.ServeMux) {
	mux.Handle("GET /account", secure(http.HandlerFunc(p.accountPage)))
	mux.Handle("POST /account/link", secure(http.HandlerFunc(p.accountLink)))
	mux.Handle("POST /account/reauth", secure(http.HandlerFunc(p.accountReauth)))
	mux.Handle("POST /account/unlink", secure(http.HandlerFunc(p.accountAction("unlink"))))
	mux.Handle("POST /account/primary", secure(http.HandlerFunc(p.accountAction("primary"))))
	mux.Handle("POST /account/withdraw", secure(http.HandlerFunc(p.accountAction("withdraw"))))
	mux.Handle("POST /account/logout", secure(http.HandlerFunc(p.accountAction("logout"))))
}

// accountSession returns the validated session, or renders the refusal.
// Validation includes the generation check, so a session issued before
// withdrawal, re-registration or an admin generation bump is refused
// even though its cookie has not expired (spec 5).
func (p *Provider) accountSession(w http.ResponseWriter, r *http.Request) (session, bool) {
	if p.Accounts == nil || p.Auth == nil {
		http.NotFound(w, r)
		return session{}, false
	}
	s, ok, err := p.validSession(r)
	if err != nil {
		slog.Warn("session check failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return session{}, false
	}
	if !ok {
		p.clearSession(w)
		p.page(w, http.StatusForbidden, pageData{Error: "ブリッジへのログインが必要です。まず通常のログインを済ませてください。"})
		return session{}, false
	}
	return s, true
}

func (p *Provider) renderAccount(w http.ResponseWriter, r *http.Request, sub, notice, errMsg string) {
	p.renderAccountReauth(w, r, sub, notice, errMsg, false)
}

func (p *Provider) renderAccountReauth(w http.ResponseWriter, r *http.Request, sub, notice, errMsg string, reauth bool) {
	accts, err := p.Accounts.Accounts(r.Context(), sub)
	if err != nil {
		slog.Warn("account list failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if len(accts) == 0 {
		p.clearSession(w)
		p.page(w, http.StatusForbidden, pageData{Error: "ブリッジへのログインが必要です。まず通常のログインを済ませてください。"})
		return
	}
	htmlPageHeader(w)
	_ = accountTmpl.Execute(w, accountPageData{
		Accounts: accts, Notice: notice, Error: errMsg, Reauth: reauth,
		OperatorURL: p.OperatorURL,
	})
}

// needReauth refuses an operation whose step-up window has passed and
// shows the re-authentication form instead. The operation is not
// queued: after re-authenticating, the person repeats it.
func (p *Provider) needReauth(w http.ResponseWriter, r *http.Request, sub string) {
	p.renderAccountReauth(w, r, sub, "",
		"前回の本人確認から時間が経っています。紐づいているアカウントで本人確認をやり直してから、操作をもう一度行ってください。",
		true)
}

func (p *Provider) accountPage(w http.ResponseWriter, r *http.Request) {
	s, ok := p.accountSession(w, r)
	if !ok {
		return
	}
	notice := ""
	switch {
	case r.URL.Query().Get("linked") == "1":
		notice = "アカウントを追加しました。"
	case r.URL.Query().Get("reauth") == "1":
		notice = "本人確認をやり直しました。操作をもう一度行ってください。"
	}
	p.renderAccount(w, r, s.Sub, notice, "")
}

// startUpstream resolves the handle and sends the browser upstream for
// an account-management flow (link or reauth). It renders the account
// page with an error and returns false when it cannot start.
func (p *Provider) startUpstream(w http.ResponseWriter, r *http.Request, sub, input string, f *flow) bool {
	t, err := p.Resolver.Resolve(r.Context(), input)
	if err != nil {
		if errors.Is(err, budget.ErrBusy) {
			w.Header().Set("Retry-After", "5")
		}
		p.renderAccount(w, r, sub, "", userMessage(err, "このサーバーにはログインできません。"))
		return false
	}
	up, ok := p.Upstreams[t.Method]
	if !ok {
		p.renderAccount(w, r, sub, "", "このサーバーの方式には対応していません。")
		return false
	}
	dest, state, err := up.Start(r.Context(), t, p.callbackURL(t.Method))
	if err != nil {
		slog.Warn("account flow start failed", "host", t.Host, "method", t.Method, "err", err)
		if errors.Is(err, budget.ErrBusy) {
			w.Header().Set("Retry-After", "5")
		}
		p.renderAccount(w, r, sub, "", userMessage(err, "サーバーに接続できませんでした。"))
		return false
	}
	// This flow replaces the flow cookie; a held account from an
	// abandoned register detour is given back, not carried over.
	p.abandonPendingLink(r)
	f.Target, f.Up = &t, state
	if err := p.setFlow(w, f); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return false
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
	return true
}

// sameOrigin is the CSRF check on every form POST: a present Origin
// header must be the issuer's own origin. The refusal names both
// values (neither is secret) so a misconfigured issuer or a page
// reached under another hostname is diagnosable from the error page
// alone, instead of a bare "cross-origin request".
func sameOrigin(w http.ResponseWriter, r *http.Request, issuer string) bool {
	// An opaque origin serialises as "null" (sandboxed contexts,
	// some browsers under a no-referrer policy). It carries no
	// origin to check, so it is treated like an absent header:
	// the flow and session cookies are SameSite=Lax, so a
	// cross-site POST arrives without them and fails on the
	// missing flow or session instead.
	if o := r.Header.Get("Origin"); o != "" && o != "null" && o != originOf(issuer) {
		slog.Warn("cross-origin POST refused", "origin", o, "issuer_origin", originOf(issuer), "path", r.URL.Path)
		http.Error(w, "cross-origin request: Origin "+o+" does not match issuer "+originOf(issuer), http.StatusForbidden)
		return false
	}
	return true
}

// accountLink starts an upstream login whose result is linked to the
// session's person instead of issuing a code. The session's own
// authentication must be fresh: proving the new account alone does not
// prove the person the session belongs to.
func (p *Provider) accountLink(w http.ResponseWriter, r *http.Request) {
	s, ok := p.accountSession(w, r)
	if !ok {
		return
	}
	if !sameOrigin(w, r, p.Issuer) {
		return
	}
	if !p.freshAuth(s, p.linkFresh()) {
		p.needReauth(w, r, s.Sub)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	input := strings.TrimSpace(r.PostFormValue("handle"))
	if input == "" {
		p.renderAccount(w, r, s.Sub, "", "追加するアカウントかサーバーを入力してください。")
		return
	}
	p.startUpstream(w, r, s.Sub, input, &flow{LinkSub: s.Sub})
}

// accountReauth starts an upstream login with an already-linked
// account to refresh the session's authentication time (step-up).
func (p *Provider) accountReauth(w http.ResponseWriter, r *http.Request) {
	s, ok := p.accountSession(w, r)
	if !ok {
		return
	}
	if !sameOrigin(w, r, p.Issuer) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	input := strings.TrimSpace(r.PostFormValue("handle"))
	if input == "" {
		p.renderAccountReauth(w, r, s.Sub, "", "紐づいているアカウントを入力してください。", true)
		return
	}
	p.startUpstream(w, r, s.Sub, input, &flow{ReauthSub: s.Sub})
}

func (p *Provider) accountAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := p.accountSession(w, r)
		if !ok {
			return
		}
		sub := s.Sub
		if !sameOrigin(w, r, p.Issuer) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		host, id := r.PostFormValue("host"), r.PostFormValue("id")
		var err error
		notice := ""
		switch action {
		case "unlink":
			if !p.freshAuth(s, p.destructiveFresh()) {
				p.needReauth(w, r, sub)
				return
			}
			err = p.Accounts.Unlink(r.Context(), sub, host, id)
			notice = "アカウントを外しました。"
		case "primary":
			// Not destructive and reversible from this page, so no
			// step-up: the session alone is enough.
			err = p.Accounts.SetPrimary(r.Context(), sub, host, id)
			notice = "主アカウントを変更しました。Matrix のユーザー名は変わりません。"
		case "withdraw":
			if r.PostFormValue("confirm") != "yes" {
				p.renderAccount(w, r, sub, "", "退会する場合は確認のチェックを入れてください。")
				return
			}
			if !p.freshAuth(s, p.destructiveFresh()) {
				p.needReauth(w, r, sub)
				return
			}
			err = p.Accounts.Withdraw(r.Context(), sub)
			if err == nil {
				p.clearSession(w)
				p.page(w, http.StatusOK, pageData{Error: "退会しました。保持していた連携は取り消し、データを削除しました。"})
				return
			}
		case "logout":
			p.clearSession(w)
			p.page(w, http.StatusOK, pageData{Error: "ブリッジからログアウトしました。"})
			return
		}
		if err != nil {
			slog.Info("account action refused", "action", action, "err", err)
			p.renderAccount(w, r, sub, "", userMessage(err, "操作できませんでした。"))
			return
		}
		p.renderAccount(w, r, sub, notice, "")
	}
}

var accountTmpl = template.Must(template.New("account").Parse(`<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>アカウント</title>
<style>body{max-width:32rem}
input{box-sizing:border-box;padding:.5rem;font-size:1rem}
button{padding:.4rem 1rem;font-size:1rem}
li{margin:.8rem 0}form{display:inline}` + pageCSS + `</style></head><body>
<h1>アカウント</h1>
{{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
{{if .Reauth}}<h2>本人確認のやり直し</h2>
<p><small>上に紐づいているアカウントのどれかでログイン確認をします。終わったら、したかった操作をもう一度行ってください。</small></p>
<form method="post" action="/account/reauth">
<label>アカウント(@user@example.com)かサーバー名 <input name="handle" required></label>
<button type="submit">本人確認をやり直す</button>
</form>
{{end}}
<p>紐づいているアカウント:</p>
<ul>
{{range .Accounts}}<li>{{.Acct}} <small>({{.Software}})</small>{{if .Primary}} <strong>主アカウント</strong>{{end}}{{if .Dead}} <span class="err">失効: {{.Dead}}</span>{{end}}
{{if not .Primary}}<form method="post" action="/account/primary"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="id" value="{{.ID}}"><button type="submit">主アカウントにする</button></form>{{end}}
<form method="post" action="/account/unlink"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="id" value="{{.ID}}"><button type="submit">外す</button></form>
</li>{{end}}
</ul>
<p><small>外したアカウントは、しばらくの間、新規登録や別の利用者への追加ができません。同じ利用者へ戻す追加はすぐにできます。</small></p>
<h2>アカウントを追加</h2>
<p><small>直近の認証記録によっては、先に既存のアカウントでのログインを求めることがあります。</small></p>
<form method="post" action="/account/link">
<label>アカウント(@user@example.com)かサーバー名 <input name="handle" required></label>
<button type="submit">追加する</button>
</form>
<h2>退会</h2>
<p><small>保持している連携を取り消し、ブリッジのデータを削除します。Matrix のアカウント自体は残ります。</small></p>
<form method="post" action="/account/withdraw">
<label><input type="checkbox" name="confirm" value="yes"> 退会します</label>
<button type="submit">退会する</button>
</form>
<p><form method="post" action="/account/logout"><button type="submit">ブリッジからログアウト</button></form></p>
` + footerTmpl + `
</body></html>`))

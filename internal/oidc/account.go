package oidc

import (
	"html/template"
	"log/slog"
	"net/http"
	"strings"
)

// The /account page (DB modes): list linked accounts, link another one
// (spec 5: only while logged in to the bridge), unlink, choose the
// primary, withdraw. Every action is a same-origin POST; the session
// cookie is SameSite=Lax and the Origin header is checked when present.

type accountPageData struct {
	Accounts []AccountInfo
	Notice   string
	Error    string
}

func (p *Provider) registerAccount(mux *http.ServeMux) {
	mux.Handle("GET /account", secure(http.HandlerFunc(p.accountPage)))
	mux.Handle("POST /account/link", secure(http.HandlerFunc(p.accountLink)))
	mux.Handle("POST /account/unlink", secure(http.HandlerFunc(p.accountAction("unlink"))))
	mux.Handle("POST /account/primary", secure(http.HandlerFunc(p.accountAction("primary"))))
	mux.Handle("POST /account/withdraw", secure(http.HandlerFunc(p.accountAction("withdraw"))))
	mux.Handle("POST /account/logout", secure(http.HandlerFunc(p.accountAction("logout"))))
}

// accountSession returns the session sub, or renders the refusal.
func (p *Provider) accountSession(w http.ResponseWriter, r *http.Request) (string, bool) {
	if p.Accounts == nil || p.Auth == nil {
		http.NotFound(w, r)
		return "", false
	}
	sub, ok := p.getSession(r)
	if !ok {
		p.page(w, http.StatusForbidden, pageData{Error: "ブリッジへのログインが必要です。まず通常のログインを済ませてください。"})
		return "", false
	}
	return sub, true
}

func (p *Provider) renderAccount(w http.ResponseWriter, r *http.Request, sub, notice, errMsg string) {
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = accountTmpl.Execute(w, accountPageData{Accounts: accts, Notice: notice, Error: errMsg})
}

func (p *Provider) accountPage(w http.ResponseWriter, r *http.Request) {
	sub, ok := p.accountSession(w, r)
	if !ok {
		return
	}
	notice := ""
	if r.URL.Query().Get("linked") == "1" {
		notice = "アカウントを追加しました。"
	}
	p.renderAccount(w, r, sub, notice, "")
}

// accountLink starts an upstream login whose result is linked to the
// session's person instead of issuing a code.
func (p *Provider) accountLink(w http.ResponseWriter, r *http.Request) {
	sub, ok := p.accountSession(w, r)
	if !ok {
		return
	}
	if o := r.Header.Get("Origin"); o != "" && o != originOf(p.Issuer) {
		http.Error(w, "cross-origin request", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	input := strings.TrimSpace(r.PostFormValue("handle"))
	if input == "" {
		p.renderAccount(w, r, sub, "", "追加するアカウントかサーバーを入力してください。")
		return
	}
	t, err := p.Resolver.Resolve(r.Context(), input)
	if err != nil {
		p.renderAccount(w, r, sub, "", userMessage(err, "このサーバーにはログインできません。"))
		return
	}
	up, ok := p.Upstreams[t.Method]
	if !ok {
		p.renderAccount(w, r, sub, "", "このサーバーの方式には対応していません。")
		return
	}
	dest, state, err := up.Start(r.Context(), t, p.callbackURL(t.Method))
	if err != nil {
		slog.Warn("link start failed", "host", t.Host, "method", t.Method, "err", err)
		p.renderAccount(w, r, sub, "", userMessage(err, "サーバーに接続できませんでした。"))
		return
	}
	f := &flow{LinkSub: sub, Target: &t, Up: state}
	if err := p.setFlow(w, f); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (p *Provider) accountAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub, ok := p.accountSession(w, r)
		if !ok {
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != originOf(p.Issuer) {
			http.Error(w, "cross-origin request", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		host, id := r.PostFormValue("host"), r.PostFormValue("id")
		var err error
		notice := ""
		switch action {
		case "unlink":
			err = p.Accounts.Unlink(r.Context(), sub, host, id)
			notice = "アカウントを外しました。"
		case "primary":
			err = p.Accounts.SetPrimary(r.Context(), sub, host, id)
			notice = "主アカウントを変更しました。Matrix のユーザー名は変わりません。"
		case "withdraw":
			if r.PostFormValue("confirm") != "yes" {
				p.renderAccount(w, r, sub, "", "退会する場合は確認のチェックを入れてください。")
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
<style>
body{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.6}
input{box-sizing:border-box;padding:.5rem;font-size:1rem}
button{padding:.4rem 1rem;font-size:1rem}
.err{color:#b00020}.notice{color:#17603a}
li{margin:.8rem 0}form{display:inline}
small{color:#555}
</style></head><body>
<h1>アカウント</h1>
{{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<p>紐づいているアカウント:</p>
<ul>
{{range .Accounts}}<li>{{.Acct}} <small>({{.Software}})</small>{{if .Primary}} <strong>主アカウント</strong>{{end}}{{if .Dead}} <span class="err">失効: {{.Dead}}</span>{{end}}
{{if not .Primary}}<form method="post" action="/account/primary"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="id" value="{{.ID}}"><button type="submit">主アカウントにする</button></form>{{end}}
<form method="post" action="/account/unlink"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="id" value="{{.ID}}"><button type="submit">外す</button></form>
</li>{{end}}
</ul>
<h2>アカウントを追加</h2>
<p><small>追加するアカウントでもログイン確認をします。両方を操作できることが確認できたときだけ紐づきます。</small></p>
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
</body></html>`))

package mastodon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/netguard"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
)

const account = `{"id":"110","username":"okin","acct":"okin","display_name":"おき","avatar":"https://m.example/a.png",
"url":"https://m.example/@okin","uri":"https://m.example/users/okin","bot":false,"locked":false,
"created_at":"2022-11-01T00:00:00.000Z",
"fields":[{"name":"x","value":"plain","verified_at":null},
{"name":"web","value":"<a href=\"https://okin.example/?a=1&amp;b=2\" rel=\"me\">okin.example</a>","verified_at":"2024-01-01T00:00:00Z"}],
"source":{"language":"ja"}}`

type fake struct {
	*httptest.Server
	oldServer  bool
	registered []string
	forgetApp  bool
	revoked    int
}

func newFake(t *testing.T, old bool) (*fake, *http.Client, oidc.Target) {
	f := &fake{oldServer: old}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch r.URL.Path {
		case "/api/v1/apps":
			sc := r.PostForm.Get("scopes")
			f.registered = append(f.registered, sc)
			if f.oldServer && sc == "profile" {
				w.WriteHeader(422)
				w.Write([]byte(`{"error":"Validation failed: Scopes are invalid"}`))
				return
			}
			w.Write([]byte(`{"client_id":"CID","client_secret":"CSEC"}`))
		case "/oauth/token":
			if f.forgetApp {
				w.WriteHeader(401)
				w.Write([]byte(`{"error":"invalid_client"}`))
				return
			}
			if r.PostForm.Get("client_secret") != "CSEC" || r.PostForm.Get("code") != "C" {
				w.WriteHeader(400)
				w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			w.Write([]byte(`{"access_token":"MTOK"}`))
		case "/api/v1/accounts/verify_credentials":
			if r.Header.Get("Authorization") != "Bearer MTOK" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(account))
		case "/oauth/revoke":
			f.revoked++
			w.Write([]byte(`{}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.Close)
	c := netguard.Client(netguard.Options{AllowPrivate: true, AnyPort: true}, f.Client().Transport.(*http.Transport))
	u, _ := url.Parse(f.URL)
	return f, c, oidc.Target{Method: "mastodon", Host: "m.example", APIHost: u.Host}
}

func login(t *testing.T, m *Mastodon, tg oidc.Target) (map[string]string, error) {
	t.Helper()
	cb := "https://bridge.example/callback/mastodon"
	dest, st, err := m.Start(context.Background(), tg, cb)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dest)
	if u.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("no PKCE: %s", dest)
	}
	req := httptest.NewRequest("GET", "/cb?code=C&state="+st["state"], nil)
	_, err = m.Finish(context.Background(), req, tg, cb, st)
	return st, err
}

func TestLoginAndRevoke(t *testing.T) {
	f, c, tg := newFake(t, false)
	m := &Mastodon{HTTP: c, Apps: &MemoryAppStore{}, AppName: "fediu.casa", Website: "https://fediu.casa"}
	cb := "https://bridge.example/callback/mastodon"
	dest, st, err := m.Start(context.Background(), tg, cb)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(dest); u.Query().Get("scope") != "profile" {
		t.Fatalf("scope: %s", dest)
	}
	req := httptest.NewRequest("GET", "/cb?code=C&state="+st["state"], nil)
	id, err := m.Finish(context.Background(), req, tg, cb, st)
	if err != nil {
		t.Fatal(err)
	}
	if id.ID != "110" || id.Host != "m.example" || id.Token != "MTOK" || id.Website != "https://okin.example/?a=1&b=2" ||
		id.ActorURI != "https://m.example/users/okin" || id.Locale != "ja" {
		t.Fatalf("%+v", id)
	}
	if err := m.Revoke(context.Background(), tg, "MTOK"); err != nil || f.revoked != 1 {
		t.Fatalf("revoke: %v", err)
	}
	// Registered once, reused.
	login(t, m, tg)
	if len(f.registered) != 1 {
		t.Fatalf("registered %v", f.registered)
	}
}

func TestOldServerFallsBackToReadAccounts(t *testing.T) {
	f, c, tg := newFake(t, true)
	m := &Mastodon{HTTP: c, Apps: &MemoryAppStore{}, AppName: "x", Website: "https://x.example"}
	if _, err := login(t, m, tg); err != nil {
		t.Fatal(err)
	}
	if len(f.registered) != 2 || f.registered[1] != "read:accounts" {
		t.Fatalf("registered %v", f.registered)
	}
}

func TestInvalidClientReregisters(t *testing.T) {
	f, c, tg := newFake(t, false)
	m := &Mastodon{HTTP: c, Apps: &MemoryAppStore{}, AppName: "x", Website: "https://x.example"}
	f.forgetApp = true
	_, err := login(t, m, tg)
	var ue *oidc.UserError
	if !errors.As(err, &ue) {
		t.Fatalf("want user error, got %v", err)
	}
	f.forgetApp = false
	if _, err := login(t, m, tg); err != nil {
		t.Fatal(err)
	}
	if len(f.registered) != 2 {
		t.Fatalf("registered %v", f.registered)
	}
}

func TestRemoteAccountRefused(t *testing.T) {
	if _, err := (Account{ID: "1", Username: "a", Acct: "a@b.example"}).Identity(oidc.Target{Host: "m.example"}); err == nil {
		t.Fatal("remote account accepted")
	}
}

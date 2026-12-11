package misskey

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/netguard"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
)

const userJSON = `{"id":"9x","username":"okin","host":null,"name":"おき","avatarUrl":"https://mi.example/a.png",
"isBot":false,"isLocked":true,"createdAt":"2020-01-02T03:04:05.000Z","updatedAt":"2026-12-01T00:00:00.000Z",
"birthday":"1999-03-19","lang":"ja","verifiedLinks":["https://okin.example/"]}`

type fake struct {
	*httptest.Server
	revoked []string
	checked int
}

func newFake(t *testing.T) (*fake, *http.Client, oidc.Target) {
	f := &fake{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]string
		json.Unmarshal(b, &body)
		switch {
		case r.URL.Path == "/api/miauth/sess-1/check":
			f.checked++
			if f.checked > 1 {
				w.Write([]byte(`{"ok":false}`))
				return
			}
			w.Write([]byte(`{"ok":true,"token":"TOK","user":` + userJSON + `}`))
		case strings.HasPrefix(r.URL.Path, "/api/miauth/"):
			w.Write([]byte(`{"ok":false}`))
		case r.URL.Path == "/api/i/revoke-token":
			f.revoked = append(f.revoked, body["token"])
			w.WriteHeader(204)
		case r.URL.Path == "/oauth/token":
			form, _ := url.ParseQuery(string(b))
			if form.Get("code") != "C" || form.Get("code_verifier") == "" || form.Get("client_id") != "https://bridge.example/client" {
				w.WriteHeader(400)
				w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			w.Write([]byte(`{"access_token":"OTOK","token_type":"Bearer"}`))
		case r.URL.Path == "/api/i":
			if body["i"] != "OTOK" {
				w.WriteHeader(401)
				w.Write([]byte(`{"error":{"code":"AUTHENTICATION_FAILED"}}`))
				return
			}
			w.Write([]byte(userJSON))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.Close)
	c := netguard.Client(netguard.Options{AllowPrivate: true, AnyPort: true}, f.Client().Transport.(*http.Transport))
	u, _ := url.Parse(f.URL)
	tg := oidc.Target{Method: "miauth", Host: "mi.example", APIHost: u.Host,
		AuthURL: f.URL + "/oauth/authorize", TokenURL: f.URL + "/oauth/token"}
	return f, c, tg
}

func TestMiAuth(t *testing.T) {
	f, c, tg := newFake(t)
	m := &MiAuth{HTTP: c, AppName: "fediu.casa ログイン"}
	dest, st, err := m.Start(context.Background(), tg, "https://bridge.example/callback/miauth")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dest)
	if !strings.HasPrefix(u.Path, "/miauth/") || u.Query().Get("callback") != "https://bridge.example/callback/miauth" || u.Query().Has("permission") {
		t.Fatalf("start url %s", dest)
	}
	if strings.TrimPrefix(u.Path, "/miauth/") != st["session"] {
		t.Fatal("session not kept")
	}
	// Use a fixed session the fake knows.
	st["session"] = "sess-1"
	req := httptest.NewRequest("GET", "/callback/miauth?session=other", nil)
	if _, err := m.Finish(context.Background(), req, tg, "", st); err == nil {
		t.Fatal("mismatched session accepted")
	}
	req = httptest.NewRequest("GET", "/callback/miauth?session=sess-1", nil)
	id, err := m.Finish(context.Background(), req, tg, "", st)
	if err != nil {
		t.Fatal(err)
	}
	if id.ID != "9x" || id.Host != "mi.example" || id.Token != "TOK" || id.Website != "https://okin.example/" ||
		id.Birthdate != "1999-03-19" || !id.Locked || id.UpdatedAt.IsZero() || id.Profile != tg.API()+"/@okin" {
		t.Fatalf("%+v", id)
	}
	if err := m.Revoke(context.Background(), tg, "TOK"); err != nil || len(f.revoked) != 1 || f.revoked[0] != "TOK" {
		t.Fatalf("revoke %v %v", err, f.revoked)
	}
	// A session is good once.
	_, err = m.Finish(context.Background(), req, tg, "", st)
	var ue *oidc.UserError
	if !errors.As(err, &ue) {
		t.Fatalf("second check: %v", err)
	}
}

func TestOAuth2(t *testing.T) {
	_, c, tg := newFake(t)
	o := &OAuth2{HTTP: c, ClientID: "https://bridge.example/client"}
	cb := "https://bridge.example/callback/misskey-oauth2"
	dest, st, err := o.Start(context.Background(), tg, cb)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dest)
	q := u.Query()
	if q.Get("scope") != "read:account" || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != o.ClientID || q.Get("state") != st["state"] {
		t.Fatalf("start %s", dest)
	}
	bad := httptest.NewRequest("GET", "/cb?code=C&state=nope", nil)
	if _, err := o.Finish(context.Background(), bad, tg, cb, st); err == nil {
		t.Fatal("bad state accepted")
	}
	deny := httptest.NewRequest("GET", "/cb?error=access_denied&state="+st["state"], nil)
	if _, err := o.Finish(context.Background(), deny, tg, cb, st); !errors.Is(err, oidc.ErrDenied) {
		t.Fatalf("deny: %v", err)
	}
	ok := httptest.NewRequest("GET", "/cb?code=C&state="+st["state"], nil)
	id, err := o.Finish(context.Background(), ok, tg, cb, st)
	if err != nil || id.Token != "OTOK" || id.Username != "okin" {
		t.Fatalf("%v %+v", err, id)
	}
}

func TestRemoteUserRefused(t *testing.T) {
	h := "other.example"
	if _, err := (User{ID: "1", Username: "x", Host: &h}).Identity(oidc.Target{Host: "mi.example"}); err == nil {
		t.Fatal("remote user accepted")
	}
}

func TestClientPage(t *testing.T) {
	rr := httptest.NewRecorder()
	ClientPage("https://bridge.example/client", "https://bridge.example/callback/misskey-oauth2", "fediu.casa").ServeHTTP(rr, httptest.NewRequest("GET", "/client", nil))
	b := rr.Body.String()
	if !strings.Contains(b, `<link rel="redirect_uri" href="https://bridge.example/callback/misskey-oauth2">`) ||
		!strings.Contains(b, `class="h-app"`) || !strings.Contains(rr.Header().Get("Link"), `rel="redirect_uri"`) {
		t.Fatalf("%s", b)
	}
}

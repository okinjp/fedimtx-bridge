package liveness

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/okinjp/fedimtx-bridge/internal/identity"
	"github.com/okinjp/fedimtx-bridge/internal/store"
)

var ctx = context.Background()

// fakeUpstream answers by path from a table of status/body.
type fakeUpstream struct {
	routes map[string]struct {
		status int
		body   string
	}
}

func (f fakeUpstream) handler(w http.ResponseWriter, r *http.Request) {
	rt, ok := f.routes[r.URL.Path]
	if !ok {
		w.WriteHeader(404)
		w.Write([]byte(`{"error":"not found"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(rt.status)
	w.Write([]byte(rt.body))
}

func checkerFor(t *testing.T, routes map[string]struct {
	status int
	body   string
}) (*Checker, store.Account) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(fakeUpstream{routes}.handler))
	t.Cleanup(srv.Close)
	c := &Checker{HTTP: srv.Client(), BaseURL: func(store.Account) string { return srv.URL }}
	a := store.Account{
		Host: "mi.example", ID: "1", Acct: "alice@mi.example", Username: "alice",
		Software: "misskey", Method: "miauth", Token: "tok",
		Profile: identity.Identity{Software: "misskey", Host: "mi.example", ID: "1", Username: "alice"},
	}
	return c, a
}

func route(status int, body string) struct {
	status int
	body   string
} {
	return struct {
		status int
		body   string
	}{status, body}
}

func TestProbeMisskey(t *testing.T) {
	user := `{"id":"1","username":"alice","host":null,"name":"アリス","createdAt":"2026-01-01T00:00:00Z"}`
	cases := []struct {
		name   string
		routes map[string]struct {
			status int
			body   string
		}
		outcome string
		reason  string
	}{
		{"alive oauth2", map[string]struct {
			status int
			body   string
		}{"/api/i": route(200, user)}, "alive", ""},
		{"deleted flag", map[string]struct {
			status int
			body   string
		}{"/api/i": route(200, `{"id":"1","username":"alice","host":null,"isDeleted":true,"createdAt":"2026-01-01T00:00:00Z"}`)}, "dead", "deleted"},
		{"suspended", map[string]struct {
			status int
			body   string
		}{"/api/i": route(403, `{"error":{"code":"YOUR_ACCOUNT_SUSPENDED"}}`)}, "dead", "suspended"},
		{"zero permission alive", map[string]struct {
			status int
			body   string
		}{
			"/api/i":          route(403, `{"error":{"code":"PERMISSION_DENIED"}}`),
			"/api/users/show": route(200, user),
		}, "alive", ""},
		{"token gone, account stands", map[string]struct {
			status int
			body   string
		}{
			"/api/i":          route(401, `{"error":{"code":"AUTHENTICATION_FAILED"}}`),
			"/api/users/show": route(200, user),
		}, "unlinked", ""},
		{"token gone, account deleted", map[string]struct {
			status int
			body   string
		}{
			"/api/i":          route(401, `{"error":{"code":"AUTHENTICATION_FAILED"}}`),
			"/api/users/show": route(404, `{"error":{"code":"NO_SUCH_USER"}}`),
		}, "dead", "deleted"},
		{"rate limited holds", map[string]struct {
			status int
			body   string
		}{"/api/i": route(429, `{"error":{"code":"RATE_LIMIT_EXCEEDED"}}`)}, "held", ""},
		{"server error holds", map[string]struct {
			status int
			body   string
		}{"/api/i": route(500, `{"error":{"code":"INTERNAL_ERROR"}}`)}, "held", ""},
	}
	for _, tc := range cases {
		c, a := checkerFor(t, tc.routes)
		got := c.Probe(ctx, a)
		if got.Outcome != tc.outcome || got.DeadReason != tc.reason {
			t.Errorf("%s: got %s/%s want %s/%s", tc.name, got.Outcome, got.DeadReason, tc.outcome, tc.reason)
		}
		if tc.outcome == "alive" && got.Profile == nil {
			t.Errorf("%s: alive without profile", tc.name)
		}
	}
	// Connection failure: held, counts toward host-gone grace.
	c, a := checkerFor(t, nil)
	c.BaseURL = func(store.Account) string { return "http://127.0.0.1:1" }
	got := c.Probe(ctx, a)
	if got.Outcome != "held" || !got.HostGone {
		t.Errorf("connection failure: %+v", got)
	}
}

func TestProbeMastodon(t *testing.T) {
	acc := `{"id":"1","username":"alice","acct":"alice","display_name":"アリス","created_at":"2026-01-01T00:00:00Z"}`
	mk := func(routes map[string]struct {
		status int
		body   string
	}) (*Checker, store.Account) {
		c, a := checkerFor(t, routes)
		a.Software, a.Method, a.Host = "mastodon", "mastodon", "m.example"
		a.Profile.Software, a.Profile.Host = "mastodon", "m.example"
		return c, a
	}
	cases := []struct {
		name   string
		routes map[string]struct {
			status int
			body   string
		}
		outcome string
		reason  string
	}{
		{"alive", map[string]struct {
			status int
			body   string
		}{"/api/v1/accounts/verify_credentials": route(200, acc)}, "alive", ""},
		{"memorial state", map[string]struct {
			status int
			body   string
		}{"/api/v1/accounts/verify_credentials": route(200, `{"id":"1","username":"alice","acct":"alice","created_at":"2026-01-01T00:00:00Z","state":{"functional":false,"error_code":"memorial"}}`)}, "dead", "memorial"},
		{"login disabled state", map[string]struct {
			status int
			body   string
		}{"/api/v1/accounts/verify_credentials": route(200, `{"id":"1","username":"alice","acct":"alice","created_at":"2026-01-01T00:00:00Z","state":{"functional":false,"error_code":"login_disabled"}}`)}, "dead", "suspended"},
		{"pending holds", map[string]struct {
			status int
			body   string
		}{"/api/v1/accounts/verify_credentials": route(200, `{"id":"1","username":"alice","acct":"alice","created_at":"2026-01-01T00:00:00Z","state":{"functional":false,"error_code":"pending_approval"}}`)}, "held", ""},
		{"2fa holds", map[string]struct {
			status int
			body   string
		}{"/api/v1/accounts/verify_credentials": route(200, `{"id":"1","username":"alice","acct":"alice","created_at":"2026-01-01T00:00:00Z","state":{"functional":false,"error_code":"2fa_required"}}`)}, "held", ""},
		{"401 unlinked", map[string]struct {
			status int
			body   string
		}{"/api/v1/accounts/verify_credentials": route(401, `{"error":"The access token is invalid"}`)}, "unlinked", ""},
		{"403 lookup suspended", map[string]struct {
			status int
			body   string
		}{
			"/api/v1/accounts/verify_credentials": route(403, `{"error":"Your login is currently disabled"}`),
			"/api/v1/accounts/lookup":             route(200, `{"id":"1","username":"alice","acct":"alice","suspended":true,"created_at":"2026-01-01T00:00:00Z"}`),
		}, "dead", "suspended"},
		{"403 lookup memorial", map[string]struct {
			status int
			body   string
		}{
			"/api/v1/accounts/verify_credentials": route(403, `{"error":"Your login is currently disabled"}`),
			"/api/v1/accounts/lookup":             route(200, `{"id":"1","username":"alice","acct":"alice","memorial":true,"created_at":"2026-01-01T00:00:00Z"}`),
		}, "dead", "memorial"},
		{"403 lookup 404 deleted", map[string]struct {
			status int
			body   string
		}{
			"/api/v1/accounts/verify_credentials": route(403, `{"error":"Your login is currently disabled"}`),
			"/api/v1/accounts/lookup":             route(404, `{"error":"Record not found"}`),
		}, "dead", "deleted"},
		{"403 lookup 401 suspended side", map[string]struct {
			status int
			body   string
		}{
			"/api/v1/accounts/verify_credentials": route(403, `{"error":"Your login is currently disabled"}`),
			"/api/v1/accounts/lookup":             route(401, `{"error":"This method requires an authenticated user"}`),
		}, "dead", "suspended"},
		{"429 holds", map[string]struct {
			status int
			body   string
		}{"/api/v1/accounts/verify_credentials": route(429, `{"error":"Too many requests"}`)}, "held", ""},
		{"500 holds", map[string]struct {
			status int
			body   string
		}{"/api/v1/accounts/verify_credentials": route(500, `{"error":"oops"}`)}, "held", ""},
	}
	for _, tc := range cases {
		c, a := mk(tc.routes)
		got := c.Probe(ctx, a)
		if got.Outcome != tc.outcome || got.DeadReason != tc.reason {
			t.Errorf("%s: got %s/%s want %s/%s", tc.name, got.Outcome, got.DeadReason, tc.outcome, tc.reason)
		}
	}
}

func TestRunOnceRecordsDeathAndState(t *testing.T) {
	key := make([]byte, 32)
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "bridge.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	st.WithClock(func() time.Time { return now })
	a := store.Account{
		Host: "mi.example", ID: "1", Acct: "alice@mi.example", Username: "alice",
		Software: "misskey", Method: "miauth", Token: "tok",
		Profile: identity.Identity{Software: "misskey", Host: "mi.example", ID: "1", Username: "alice"},
	}
	if _, err := st.CreatePerson(ctx, store.Person{Sub: "s1", Localpart: "alice=mi.example"}, a); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(fakeUpstream{map[string]struct {
		status int
		body   string
	}{"/api/i": route(403, `{"error":{"code":"YOUR_ACCOUNT_SUSPENDED"}}`)}}.handler))
	defer srv.Close()
	recomputed := ""
	c := &Checker{
		Store: st, HTTP: srv.Client(), GracePeriod: 30 * 24 * time.Hour,
		Now:     func() time.Time { return now },
		BaseURL: func(store.Account) string { return srv.URL },
		Recompute: func(_ context.Context, sub string) error {
			recomputed = sub
			return st.SetPersonState(ctx, sub, "dead")
		},
	}
	// Not due yet.
	if n, err := c.RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("run before due: %d %v", n, err)
	}
	now = now.Add(48 * time.Hour) // past interval + jitter
	n, err := c.RunOnce(ctx)
	if err != nil || n != 1 {
		t.Fatalf("run: %d %v", n, err)
	}
	got, _ := st.GetAccount(ctx, "mi.example", "1", false)
	if got.DeadReason != "suspended" || recomputed != "s1" {
		t.Errorf("after run: %+v recomputed=%q", got, recomputed)
	}
	p, _ := st.GetPerson(ctx, "s1")
	if p.State != "dead" {
		t.Errorf("person state %q", p.State)
	}
}

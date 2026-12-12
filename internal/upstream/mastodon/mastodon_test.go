package mastodon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/budget"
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
	mu         sync.Mutex
	oldServer  bool
	registered []string
	forgetApp  bool
	failApps   bool
	revoked    int
}

func newFake(t *testing.T, old bool) (*fake, *http.Client, oidc.Target) {
	f := &fake{oldServer: old}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch r.URL.Path {
		case "/api/v1/apps":
			sc := r.PostForm.Get("scopes")
			f.mu.Lock()
			f.registered = append(f.registered, sc)
			f.mu.Unlock()
			if f.failApps {
				w.WriteHeader(500)
				w.Write([]byte(`{"error":"boom"}`))
				return
			}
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

// A failed registration is not retried during its backoff, the wait
// doubles per consecutive failure, and a success clears it.
func TestRegistrationFailureBackoff(t *testing.T) {
	f, c, tg := newFake(t, false)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	m := &Mastodon{HTTP: c, Apps: &MemoryAppStore{}, AppName: "x", Website: "https://x.example",
		Now: func() time.Time { return now }}
	cb := "https://bridge.example/callback/mastodon"
	f.failApps = true

	if _, _, err := m.Start(context.Background(), tg, cb); err == nil {
		t.Fatal("first registration should fail")
	}
	if len(f.registered) != 1 {
		t.Fatalf("registered %v", f.registered)
	}
	// Inside the first backoff (1 minute): no new POST, user-facing error.
	now = now.Add(59 * time.Second)
	_, _, err := m.Start(context.Background(), tg, cb)
	var ue *oidc.UserError
	if !errors.As(err, &ue) {
		t.Fatalf("backoff error should be user-facing, got %v", err)
	}
	if len(f.registered) != 1 {
		t.Fatalf("registration retried during backoff: %v", f.registered)
	}
	// After it: one retry, which fails and doubles the wait to 2 minutes.
	now = now.Add(2 * time.Second)
	if _, _, err := m.Start(context.Background(), tg, cb); err == nil {
		t.Fatal("second registration should fail")
	}
	if len(f.registered) != 2 {
		t.Fatalf("registered %v", f.registered)
	}
	now = now.Add(61 * time.Second)
	if _, _, err := m.Start(context.Background(), tg, cb); err == nil {
		t.Fatal("still in the doubled backoff")
	}
	if len(f.registered) != 2 {
		t.Fatalf("registration retried during doubled backoff: %v", f.registered)
	}
	// Past the doubled wait the host has recovered: registration works
	// and the failure record is cleared.
	now = now.Add(61 * time.Second)
	f.failApps = false
	if _, _, err := m.Start(context.Background(), tg, cb); err != nil {
		t.Fatal(err)
	}
	if len(f.registered) != 3 {
		t.Fatalf("registered %v", f.registered)
	}
}

// Registration takes a budget slot; a refusal sends nothing and is not
// recorded as a failure. A cached app takes no slot.
func TestRegistrationBudget(t *testing.T) {
	f, c, tg := newFake(t, false)
	limiter := budget.New(1, 1)
	m := &Mastodon{HTTP: c, Apps: &MemoryAppStore{}, AppName: "x", Website: "https://x.example",
		Budget: limiter}
	cb := "https://bridge.example/callback/mastodon"

	release, err := limiter.Acquire(tg.APIHostOrHost())
	if err != nil {
		t.Fatal(err)
	}
	// Precondition: the budget for this host is full.
	if _, err := limiter.Acquire(tg.APIHostOrHost()); !errors.Is(err, budget.ErrBusy) {
		t.Fatalf("precondition: %v", err)
	}
	if _, _, err := m.Start(context.Background(), tg, cb); !errors.Is(err, budget.ErrBusy) {
		t.Fatalf("registration over budget: %v", err)
	}
	if len(f.registered) != 0 {
		t.Fatalf("registration sent despite refusal: %v", f.registered)
	}
	release()
	// The refusal was not a failure: registration proceeds at once,
	// with no backoff in the way.
	if _, _, err := m.Start(context.Background(), tg, cb); err != nil {
		t.Fatal(err)
	}
	if len(f.registered) != 1 {
		t.Fatalf("registered %v", f.registered)
	}
	// Now the app is cached: a full budget does not refuse Start.
	release, err = limiter.Acquire(tg.APIHostOrHost())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, _, err := m.Start(context.Background(), tg, cb); err != nil {
		t.Fatalf("cached app refused by full budget: %v", err)
	}
	if len(f.registered) != 1 {
		t.Fatalf("registered %v", f.registered)
	}
}

// Concurrent first logins to one host register once, even when the
// registration fails: the waiters see the backoff, not another POST.
func TestConcurrentRegistrationOnce(t *testing.T) {
	f, c, tg := newFake(t, false)
	f.failApps = true
	m := &Mastodon{HTTP: c, Apps: &MemoryAppStore{}, AppName: "x", Website: "https://x.example",
		Budget: budget.New(32, 8)}
	cb := "https://bridge.example/callback/mastodon"
	const n = 8
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = m.Start(context.Background(), tg, cb)
		}()
	}
	wg.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.registered) != 1 {
		t.Fatalf("registered %v, want one POST", f.registered)
	}
}

func TestRemoteAccountRefused(t *testing.T) {
	if _, err := (Account{ID: "1", Username: "a", Acct: "a@b.example"}).Identity(oidc.Target{Host: "m.example"}); err == nil {
		t.Fatal("remote account accepted")
	}
}

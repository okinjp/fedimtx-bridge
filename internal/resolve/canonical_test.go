package resolve

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"gitlab.com/okin-jp-group/fediprobe"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/netguard"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
)

func TestCanonicalSameHost(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jrd+json")
		u, _ := url.Parse("https://" + r.Host)
		w.Write([]byte(`{"subject":"acct:okin@` + u.Host + `"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c := &Canonical{HTTP: netguard.Client(netguard.Options{AllowPrivate: true, AnyPort: true}, srv.Client().Transport.(*http.Transport)), Prober: fediprobe.New(0, "t")}
	h, err := c.Host(context.Background(), oidc.Target{Host: u.Host}, identity.Identity{Software: "mastodon", Username: "okin"})
	if err != nil || h != u.Host {
		t.Fatalf("%q %v", h, err)
	}
	// Misskey keeps the server.
	if h, _ := c.Host(context.Background(), oidc.Target{Host: "mi.example"}, identity.Identity{Software: "misskey"}); h != "mi.example" {
		t.Fatal(h)
	}
}

func TestCanonicalClaimRefused(t *testing.T) {
	// The server claims a domain that does not delegate back to it.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"subject":"acct:okin@mastodon.social"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	p := fediprobe.New(0, "t") // refuses nothing public; mastodon.social is unreachable from this fake
	p.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 404, Body: http.NoBody, Header: http.Header{}}, nil
	})}
	c := &Canonical{HTTP: netguard.Client(netguard.Options{AllowPrivate: true, AnyPort: true}, srv.Client().Transport.(*http.Transport)), Prober: p}
	if h, err := c.Host(context.Background(), oidc.Target{Host: u.Host}, identity.Identity{Software: "mastodon", Username: "okin"}); err == nil {
		t.Fatalf("accepted %q", h)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

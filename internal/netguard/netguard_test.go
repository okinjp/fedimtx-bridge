package netguard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestPublic(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "100.64.0.1", "169.254.169.254", "::1", "fd00::1", "fe80::1", "::ffff:192.168.1.1", "0.0.0.0"} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("%s should be refused", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	// A zone names a local interface, so a zoned address is never a public
	// destination — not even a zoned copy of a public address. (Prefix
	// containment alone would wave these through: Contains is false for a
	// zoned address, so ::1%lo read as "public" before this check.)
	for _, s := range []string{"::1%lo", "fe80::1%eth0", "2606:4700:4700::1111%eth0"} {
		ip := netip.MustParseAddr(s)
		if ip.Zone() == "" {
			t.Fatalf("%s parsed without a zone; the test would not reach the zone check", s)
		}
		if Public(ip) {
			t.Errorf("%s should be refused (zone)", s)
		}
	}
}

func TestCheckURLRefusesZone(t *testing.T) {
	// The URL form of a zoned literal, as typed into the login form or
	// handed back in upstream metadata / a redirect.
	for _, s := range []string{"https://[::1%25lo]/", "https://[fe80::1%25eth0]/"} {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if err := CheckURL(u, Options{}); !errors.Is(err, ErrRefused) {
			t.Errorf("%s should be refused: %v", s, err)
		}
	}
}

func TestRefusesLoopbackAndHTTP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := Client(Options{AnyPort: true}, srv.Client().Transport.(*http.Transport))
	if _, err := c.Get(srv.URL); !errors.Is(err, ErrRefused) {
		t.Errorf("loopback: %v", err)
	}
	c = Client(Options{}, srv.Client().Transport.(*http.Transport))
	if _, err := c.Get(srv.URL); !errors.Is(err, ErrRefused) {
		t.Errorf("port: %v", err)
	}
	if _, err := c.Get("http://example.com/"); !errors.Is(err, ErrRefused) {
		t.Errorf("http: %v", err)
	}
}

func TestRedirectsAndCap(t *testing.T) {
	n := 0
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/loop":
			n++
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/plain":
			http.Redirect(w, r, "http://"+r.Host+"/big", http.StatusFound)
		case "/big":
			w.Write([]byte(strings.Repeat("x", MaxBody+10)))
		case "/ok":
			w.Write([]byte(strings.Repeat("x", MaxBody)))
		}
	}))
	defer srv.Close()
	c := Client(Options{AllowPrivate: true, AnyPort: true}, srv.Client().Transport.(*http.Transport))
	if _, err := c.Get(srv.URL + "/loop"); !errors.Is(err, ErrRefused) || n != MaxRedirects+1 {
		t.Errorf("redirect loop: %v after %d", err, n)
	}
	if _, err := c.Get(srv.URL + "/plain"); !errors.Is(err, ErrRefused) {
		t.Errorf("redirect to http: %v", err)
	}
	resp, err := c.Get(srv.URL + "/big")
	if err == nil {
		_, err = io.ReadAll(resp.Body)
	}
	if !errors.Is(err, ErrRefused) {
		t.Errorf("big body: %v", err)
	}
	resp, err = c.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(resp.Body); err != nil || len(b) != MaxBody {
		t.Errorf("1 MB body: %v %d", err, len(b))
	}
}

// privateClient builds a client whose names lab.example and other.example
// both resolve to the test server on loopback, so only the host name (and
// the list) decides whether the private address may be dialed.
func privateClient(t *testing.T, srv *httptest.Server, listed []string) *http.Client {
	t.Helper()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true // names are made up for the test
	return Client(Options{
		AnyPort:      true,
		PrivateHosts: listed,
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}, tr)
}

func TestPrivateHostsExactList(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]

	// Listed: the private address behind lab.example may be dialed.
	c := privateClient(t, srv, []string{"lab.example"})
	resp, err := c.Get("https://lab.example:" + port + "/")
	if err != nil {
		t.Fatalf("listed private host refused: %v", err)
	}
	resp.Body.Close()

	// Not listed: the same private address behind another name is refused.
	// (If the list were ignored in the blanket direction, this would pass
	// the request and fail the test; if it were ignored the other way, the
	// listed request above would fail.)
	if _, err := c.Get("https://other.example:" + port + "/"); !errors.Is(err, ErrRefused) {
		t.Errorf("unlisted private host: %v", err)
	}
	// A subdomain of a listed host is not listed.
	if _, err := c.Get("https://sub.lab.example:" + port + "/"); !errors.Is(err, ErrRefused) {
		t.Errorf("subdomain of listed host: %v", err)
	}
	// Empty list refuses the listed name too: the default is unchanged.
	c = privateClient(t, srv, nil)
	if _, err := c.Get("https://lab.example:" + port + "/"); !errors.Is(err, ErrRefused) {
		t.Errorf("empty list: %v", err)
	}
}

func TestPrivateHostsRedirect(t *testing.T) {
	var port string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-other":
			http.Redirect(w, r, "https://other.example:"+port+"/", http.StatusFound)
		case "/to-lab":
			http.Redirect(w, r, "https://lab.example:"+port+"/ok", http.StatusFound)
		case "/ok":
			w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	port = srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	c := privateClient(t, srv, []string{"lab.example"})
	// A listed host may not bounce the bridge to an unlisted private host.
	if _, err := c.Get("https://lab.example:" + port + "/to-other"); !errors.Is(err, ErrRefused) {
		t.Errorf("redirect to unlisted private host: %v", err)
	}
	resp, err := c.Get("https://lab.example:" + port + "/to-lab")
	if err != nil {
		t.Fatalf("redirect within listed host: %v", err)
	}
	resp.Body.Close()
}

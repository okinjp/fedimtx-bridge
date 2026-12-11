package netguard

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

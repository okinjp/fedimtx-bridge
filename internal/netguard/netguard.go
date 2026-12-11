// Package netguard is the SSRF guard for every request to a server a user
// named (spec 7): https on port 443 only, no non-public address after name
// resolution (checked on the exact address dialed, so rebinding does not get
// past it), at most 3 redirects each checked the same way, a 10 s timeout and
// a 1 MB response cap.
package netguard

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

const (
	Timeout      = 10 * time.Second
	MaxBody      = 1 << 20
	MaxRedirects = 3
)

// The non-public ranges of fediprobe spec/addresses.json.
var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "100::/64",
		"2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// ErrRefused is wrapped by every error the guard itself returns.
var ErrRefused = errors.New("netguard: refused")

// Public reports whether ip may be contacted. IPv4-mapped IPv6 counts as IPv4.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Options loosen the guard. Both are for tests and explicit LAN setups only.
type Options struct {
	AllowPrivate bool // skip the address check
	AnyPort      bool // allow ports other than 443
}

func control(o Options) func(network, address string, _ syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if !o.AnyPort && port != "443" {
			return fmt.Errorf("%w: port %s", ErrRefused, port)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrRefused, address)
		}
		if !o.AllowPrivate && !Public(ip) {
			return fmt.Errorf("%w: non-public address %s", ErrRefused, address)
		}
		return nil
	}
}

// CheckURL accepts only https URLs without userinfo, on 443 unless AnyPort.
func CheckURL(u *url.URL, o Options) error {
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: not a plain https URL: %s", ErrRefused, u.Redacted())
	}
	if p := u.Port(); p != "" && p != "443" && !o.AnyPort {
		return fmt.Errorf("%w: port %s", ErrRefused, p)
	}
	return nil
}

type guardTransport struct {
	base http.RoundTripper
	o    Options
}

func (t guardTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := CheckURL(r.URL, t.o); err != nil {
		return nil, err
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = &capped{r: io.LimitReader(resp.Body, MaxBody+1), c: resp.Body}
	return resp, nil
}

// capped fails a read past MaxBody instead of silently truncating.
type capped struct {
	r io.Reader
	c io.Closer
	n int64
}

func (b *capped) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	if b.n > MaxBody {
		return n, fmt.Errorf("%w: response larger than %d bytes", ErrRefused, MaxBody)
	}
	return n, err
}

func (b *capped) Close() error { return b.c.Close() }

// Client returns the guarded HTTP client. No proxy: a proxy would connect
// elsewhere, past the guard. A base transport may be given for tests (its
// dialer is replaced unless AllowPrivate is set).
func Client(o Options, base *http.Transport) *http.Client {
	if base == nil {
		base = &http.Transport{
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        50,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: Timeout,
		}
	} else {
		base = base.Clone()
	}
	base.Proxy = nil
	d := &net.Dialer{Timeout: Timeout, Control: control(o)}
	base.DialContext = d.DialContext
	return &http.Client{
		Timeout:   Timeout,
		Transport: guardTransport{base: base, o: o},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return fmt.Errorf("%w: more than %d redirects", ErrRefused, MaxRedirects)
			}
			return CheckURL(req.URL, o)
		},
	}
}

// Package netguard is the SSRF guard for every request to a server a user
// named (spec 7): https on port 443 only, no non-public address after name
// resolution (checked on the exact address dialed, so rebinding does not get
// past it), at most 3 redirects each checked the same way, a 10 s timeout and
// a 1 MB response cap.
//
// The one exception is Options.PrivateHosts: exact host names the operator
// listed (servers.allow_private_hosts) may resolve to non-public addresses.
// That is for a lab on a private network. It is per host, never blanket: a
// redirect, a WebFinger delegation or an OAuth endpoint on any other host is
// still refused when it resolves privately, because the check runs in the
// dialer for every connection, with the host name that connection is for.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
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
// A zoned address (::1%lo) names a local interface and is never public:
// Prefix.Contains is false for zoned addresses, so the range check below
// alone would wave ::1%lo through as if it were a public destination.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Options loosen the guard.
type Options struct {
	// AllowPrivate skips the address check for every host. Tests only; the
	// configuration file cannot set it (see PrivateHosts for the operator
	// facing form).
	AllowPrivate bool
	// PrivateHosts are exact host names (lower case, no wildcards) that may
	// resolve to non-public addresses. Empty refuses every non-public
	// address, as before.
	PrivateHosts []string
	AnyPort      bool // allow ports other than 443; tests only

	// lookup resolves a host name. Tests replace it; nil uses the system
	// resolver.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// PrivateAllowed reports whether host is listed in PrivateHosts. The match
// is exact after lower-casing and dropping one trailing dot: no wildcards,
// no suffix matching, so listing a lab host never opens its neighbours.
func (o Options) PrivateAllowed(host string) bool {
	host = normalizeHost(host)
	for _, h := range o.PrivateHosts {
		if normalizeHost(h) == host {
			return true
		}
	}
	return false
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func (o Options) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	if o.lookup != nil {
		return o.lookup(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			out = append(out, ip.Unmap())
		}
	}
	return out, nil
}

// DialContext returns a dialer that enforces the guard for every connection:
// port 443 unless AnyPort, and only public addresses unless the host name
// being dialed is listed in PrivateHosts (or AllowPrivate, tests only). The
// name is resolved here and the connection is made to the checked address,
// so a second resolution cannot rebind it. TLS still sees the original host
// name: http.Transport takes the server name from the URL, not from the
// address this dialer connects to.
//
// Other clients that take a dialer (fediprobe's Prober) get the same guard
// by using this instead of their own blanket private-address switch.
func DialContext(o Options) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if !o.AnyPort && port != "443" {
			return nil, fmt.Errorf("%w: port %s", ErrRefused, port)
		}
		allowPrivate := o.AllowPrivate || o.PrivateAllowed(host)
		ips, err := o.resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		tried := 0
		for _, ip := range ips {
			if !allowPrivate && !Public(ip) {
				continue
			}
			tried++
			d := &net.Dialer{Timeout: Timeout, Control: control(o, allowPrivate)}
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, err
			}
		}
		if tried == 0 {
			return nil, fmt.Errorf("%w: non-public address for %s", ErrRefused, host)
		}
		return nil, lastErr
	}
}

// control re-checks the exact address about to be connected, in case the
// dialer resolved again on its own.
func control(o Options, allowPrivate bool) func(network, address string, _ syscall.RawConn) error {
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
		if !allowPrivate && !Public(ip) {
			return fmt.Errorf("%w: non-public address %s", ErrRefused, address)
		}
		return nil
	}
}

// CheckURL accepts only https URLs without userinfo, on 443 unless AnyPort.
// A zoned address literal (https://[::1%25lo]/) is refused here too, so a
// user-typed host or an upstream-supplied endpoint never reaches the dialer.
func CheckURL(u *url.URL, o Options) error {
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: not a plain https URL: %s", ErrRefused, u.Redacted())
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && ip.Zone() != "" {
		return fmt.Errorf("%w: zoned address: %s", ErrRefused, u.Redacted())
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
// dialer is replaced).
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
	base.DialContext = DialContext(o)
	// A DialTLSContext on a test transport would bypass the dialer above.
	base.DialTLSContext = nil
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

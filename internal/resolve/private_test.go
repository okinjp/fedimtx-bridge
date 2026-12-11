package resolve

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"gitlab.com/okin-jp-group/fediprobe"
)

// The prober's dialer is the bridge's per-host guard: an unlisted private
// address is refused as fediprobe's ErrNonPublic before connecting, a
// listed one is dialed (here nothing listens on 443, so the error is a
// plain connection failure, not a refusal).
func TestProberPrivateHosts(t *testing.T) {
	dial := func(listed []string) error {
		r := New("test", nil, listed)
		tr := r.Prober.Client.Transport.(*http.Transport)
		conn, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:443")
		if conn != nil {
			conn.Close()
		}
		return err
	}
	if err := dial(nil); !errors.Is(err, fediprobe.ErrNonPublic) {
		t.Errorf("unlisted loopback: %v", err)
	}
	if err := dial([]string{"other.example"}); !errors.Is(err, fediprobe.ErrNonPublic) {
		t.Errorf("loopback with unrelated list: %v", err)
	}
	err := dial([]string{"127.0.0.1"})
	if err == nil || errors.Is(err, fediprobe.ErrNonPublic) || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("listed loopback should be dialed, got: %v", err)
	}
	if r := New("test", nil, []string{"127.0.0.1"}); r.Prober.AllowPrivate {
		t.Error("fediprobe blanket AllowPrivate must stay off")
	}
}

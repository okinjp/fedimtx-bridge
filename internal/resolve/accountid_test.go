package resolve

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// fakeUpstream answers WebFinger and the two account APIs by path,
// recording what was asked where.
type fakeUpstream struct {
	webfinger string
	mastodon  string // "" answers 404
	misskey   string
	asked     []string
}

func (f *fakeUpstream) RoundTrip(r *http.Request) (*http.Response, error) {
	f.asked = append(f.asked, r.URL.Host+r.URL.Path)
	body, status := "", http.StatusNotFound
	switch {
	case strings.HasSuffix(r.URL.Path, "/.well-known/webfinger"):
		body, status = f.webfinger, http.StatusOK
	case r.URL.Path == "/api/v1/accounts/lookup" && f.mastodon != "":
		body, status = f.mastodon, http.StatusOK
	case r.URL.Path == "/api/users/show" && f.misskey != "":
		body, status = f.misskey, http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
		Request:    r,
	}, nil
}

func TestLookupAccountIDMastodonSeparatedDomains(t *testing.T) {
	// LOCAL_DOMAIN in the subject, WEB_DOMAIN in the self link: the
	// ID is read from the API host, the sub is made from the
	// canonical one, exactly as a login settles it.
	f := &fakeUpstream{
		webfinger: `{"subject":"acct:alice@sep.example","links":[{"rel":"self","href":"https://api.sep.example/users/okin"}]}`,
		mastodon:  `{"id":"42","username":"alice","acct":"alice"}`,
	}
	hc := &http.Client{Transport: f}
	canonical, id, err := LookupAccountID(context.Background(), hc, "alice", "sep.example")
	if err != nil {
		t.Fatal(err)
	}
	if canonical != "sep.example" || id != "42" {
		t.Errorf("canonical %q id %q", canonical, id)
	}
	if len(f.asked) != 2 || f.asked[1] != "api.sep.example/api/v1/accounts/lookup" {
		t.Errorf("asked %v", f.asked)
	}
}

func TestLookupAccountIDMisskey(t *testing.T) {
	f := &fakeUpstream{
		webfinger: `{"subject":"acct:alice@mi.example","links":[{"rel":"self","href":"https://mi.example/users/9x"}]}`,
		misskey:   `{"id":"9x","username":"alice","host":null}`,
	}
	hc := &http.Client{Transport: f}
	canonical, id, err := LookupAccountID(context.Background(), hc, "alice", "mi.example")
	if err != nil {
		t.Fatal(err)
	}
	if canonical != "mi.example" || id != "9x" {
		t.Errorf("canonical %q id %q", canonical, id)
	}
}

// An answer naming a different or remote account must not hand back
// its ID: pre-assigning that sub would link the wrong person.
func TestLookupAccountIDRefusesOtherAccount(t *testing.T) {
	f := &fakeUpstream{
		webfinger: `{"subject":"acct:alice@m.example","links":[]}`,
		mastodon:  `{"id":"7","username":"alice","acct":"alice@elsewhere.example"}`,
		misskey:   `{"id":"9x","username":"someone","host":null}`,
	}
	hc := &http.Client{Transport: f}
	if _, _, err := LookupAccountID(context.Background(), hc, "alice", "m.example"); err == nil {
		t.Fatal("lookup accepted another account's ID")
	}
}

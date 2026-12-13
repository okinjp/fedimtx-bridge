package resolve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// LookupAccountID finds the internal ID of user@host without the
// person ever logging in, for the admin CLI's pre-assignment
// (spec 11): WebFinger settles the canonical host and the API host,
// then the account is read from the API the way liveness reads it.
// The ID returned is the one a login would carry, so the sub
// computed from it is the sub that login will present. hc must be
// the guarded client; every request goes to a host WebFinger named,
// which is exactly the SSRF shape the guard exists for.
func LookupAccountID(ctx context.Context, hc *http.Client, user, host string) (canonicalHost, id string, err error) {
	jrd, err := webFinger(ctx, hc, user, host)
	if err != nil {
		return "", "", err
	}
	canonicalHost = host
	if subj := strings.TrimPrefix(jrd.Subject, "acct:"); subj != jrd.Subject {
		if _, h, ok := strings.Cut(subj, "@"); ok && h != "" {
			canonicalHost = strings.ToLower(h)
		}
	}
	apiHost := canonicalHost
	for _, l := range jrd.Links {
		if l.Rel == "self" && l.Href != "" {
			if u, perr := url.Parse(l.Href); perr == nil && u.Host != "" {
				apiHost = u.Host
			}
		}
	}
	// Mastodon first: its lookup is a plain GET and answers 404 on
	// Misskey. Misskey's users/show by username is the other shape.
	if id, err := mastodonAccountID(ctx, hc, apiHost, user); err == nil && id != "" {
		return canonicalHost, id, nil
	}
	if id, err := misskeyAccountID(ctx, hc, apiHost, user); err == nil && id != "" {
		return canonicalHost, id, nil
	}
	return "", "", fmt.Errorf("resolve: no account ID found for %s@%s", user, host)
}

type jrdDoc struct {
	Subject string `json:"subject"`
	Links   []struct {
		Rel  string `json:"rel"`
		Href string `json:"href"`
	} `json:"links"`
}

func webFinger(ctx context.Context, hc *http.Client, user, host string) (*jrdDoc, error) {
	u := "https://" + host + "/.well-known/webfinger?resource=" +
		url.QueryEscape("acct:"+user+"@"+host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/jrd+json, application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("resolve: webfinger %s: %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resolve: webfinger %s answered HTTP %d", host, resp.StatusCode)
	}
	var jrd jrdDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jrd); err != nil {
		return nil, fmt.Errorf("resolve: webfinger %s: %w", host, err)
	}
	return &jrd, nil
}

func mastodonAccountID(ctx context.Context, hc *http.Client, apiHost, user string) (string, error) {
	u := "https://" + apiHost + "/api/v1/accounts/lookup?acct=" + url.QueryEscape(user)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("lookup answered HTTP %d", resp.StatusCode)
	}
	var acc struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Acct     string `json:"acct"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&acc); err != nil {
		return "", err
	}
	// The answer must be the account asked for, local to that server:
	// a remote acct (user@other) here would hand back someone else's
	// ID and pre-assign the wrong sub.
	if acc.ID == "" || !strings.EqualFold(acc.Username, user) || strings.Contains(acc.Acct, "@") {
		return "", fmt.Errorf("lookup answered a different account")
	}
	return acc.ID, nil
}

func misskeyAccountID(ctx context.Context, hc *http.Client, apiHost, user string) (string, error) {
	body, _ := json.Marshal(map[string]any{"username": user, "host": nil})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://"+apiHost+"/api/users/show", strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("users/show answered HTTP %d", resp.StatusCode)
	}
	var u struct {
		ID       string  `json:"id"`
		Username string  `json:"username"`
		Host     *string `json:"host"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&u); err != nil {
		return "", err
	}
	if u.ID == "" || !strings.EqualFold(u.Username, user) || u.Host != nil {
		return "", fmt.Errorf("users/show answered a different account")
	}
	return u.ID, nil
}

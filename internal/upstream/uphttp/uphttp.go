// Package uphttp has the small HTTP helpers the upstream clients share.
package uphttp

import (
	"crypto/subtle"
	"errors"

	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// UserAgent identifies the bridge to upstream servers.
var UserAgent = "fedimtx-bridge/0 (+https://gitlab.com/okin-jp-group/fedimtx-bridge)"

// StatusError is a non-2xx answer. Code is Misskey's error.code or the
// OAuth error, when the body has one.
type StatusError struct {
	Status int
	Code   string
}

func (e *StatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("upstream: HTTP %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("upstream: HTTP %d", e.Status)
}

func do(c *http.Client, req *http.Request, out any) error {
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		se := &StatusError{Status: resp.StatusCode}
		var e struct {
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && len(e.Error) > 0 {
			var mk struct {
				Code string `json:"code"`
			}
			var s string
			if json.Unmarshal(e.Error, &mk) == nil && mk.Code != "" {
				se.Code = mk.Code
			} else if json.Unmarshal(e.Error, &s) == nil {
				se.Code = s
			}
		}
		return se
	}
	if out == nil || resp.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("upstream: bad JSON from %s: %w", req.URL.Host, err)
	}
	return nil
}

// PostJSON posts v as JSON and decodes the answer into out (nil to skip).
func PostJSON(ctx context.Context, c *http.Client, u string, v, out any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return do(c, req, out)
}

// PostForm posts a form, with an optional bearer token.
func PostForm(ctx context.Context, c *http.Client, u string, form url.Values, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "POST", u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return do(c, req, out)
}

// Get fetches u with an optional bearer token.
func Get(ctx context.Context, c *http.Client, u, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return do(c, req, out)
}

// Random returns n random bytes, base64url.
func Random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// PKCE returns a verifier and its S256 challenge.
func PKCE() (verifier, challenge string) {
	verifier = Random(32)
	s := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(s[:])
}

// UUID returns a random version 4 UUID.
func UUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// OAuthCode checks state and trades the code for a token.
func OAuthCode(ctx context.Context, c *http.Client, r *http.Request, tokenURL, callback string, st map[string]string, extra url.Values) (string, error) {
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(st["state"])) != 1 || st["state"] == "" {
		return "", errors.New("oauth: state mismatch")
	}
	if e := q.Get("error"); e != "" {
		if e == "access_denied" {
			return "", oidc.ErrDenied
		}
		return "", fmt.Errorf("oauth: %s", e)
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {q.Get("code")},
		"redirect_uri": {callback}, "code_verifier": {st["verifier"]},
	}
	for k, v := range extra {
		form[k] = v
	}
	var res struct {
		AccessToken string `json:"access_token"`
	}
	if err := PostForm(ctx, c, tokenURL, form, "", &res); err != nil {
		return "", err
	}
	if res.AccessToken == "" {
		return "", errors.New("oauth: no access_token")
	}
	return res.AccessToken, nil
}

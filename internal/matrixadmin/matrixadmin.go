// Package matrixadmin calls the downstream homeserver's admin HTTP API
// with a server-admin user's access token (spec 9): locking and
// unlocking an account (MSC3939, via the MSC4323 endpoints) and logging
// out every device (Synapse-compatible admin API). It also verifies a
// Matrix password for the existing-account link (spec 11) and sends
// associate commands to the admin room, the one place Tuwunel accepts
// them. Deactivation is deliberately not offered: it cannot be undone.
package matrixadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to one homeserver. Token is a server-admin user's access
// token; it is only ever sent to BaseURL, and redirects are not followed
// so it cannot leak to another host.
type Client struct {
	BaseURL string // no trailing slash
	// HostHeader, when set, replaces the Host header derived from
	// BaseURL, for a reverse proxy reached by loopback address
	// that routes by virtual host. Empty sends the BaseURL host.
	HostHeader string
	Token      string
	// AdminRoomID is the Tuwunel admin room associate commands are
	// sent to (spec 11). Empty disables Associate/OAuthDelete.
	AdminRoomID string
	// ServerName is the homeserver's server name, used to recognise
	// the admin bot's replies (@conduit:<server_name>) when waiting
	// for a command's outcome (spec 11). Empty falls back to the
	// server part of AdminRoomID.
	ServerName string
	// ReplyTimeout bounds how long Associate/OAuthDelete wait for
	// the admin bot's reply. Zero means 8 seconds.
	ReplyTimeout time.Duration
	HTTP         *http.Client // nil means a default with a 15s timeout

	replyPoll  time.Duration // zero means 300ms; tests shorten it
	replyGrace time.Duration // zero means 1s; tests shorten it
}

// StatusError is a non-2xx answer. Code is the Matrix errcode when the
// server sent one. It never carries the token.
type StatusError struct {
	Status int
	Code   string
	Msg    string
}

func (e *StatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("matrix admin: HTTP %d %s: %s", e.Status, e.Code, e.Msg)
	}
	return fmt.Sprintf("matrix admin: HTTP %d: %s", e.Status, e.Msg)
}

// NotFound says whether err is the homeserver saying the user (or the
// endpoint) does not exist.
func NotFound(err error) bool {
	se, ok := err.(*StatusError)
	return ok && se.Status == http.StatusNotFound
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// newRequest builds one request to BaseURL+path, applying the
// configured Host header override. Every request this client makes
// goes through here, so the override cannot be forgotten on one
// path (login proof, associate, admin calls alike).
func (c *Client) newRequest(ctx context.Context, method, path string, body any) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.BaseURL, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	if c.HostHeader != "" {
		req.Host = c.HostHeader
	}
	return req, nil
}

// do sends one request and decodes a JSON answer into out (may be nil).
func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	req, err := c.newRequest(ctx, method, path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("matrix admin: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		se := &StatusError{Status: resp.StatusCode, Msg: strings.TrimSpace(string(data))}
		var e struct {
			Code string `json:"errcode"`
			Msg  string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Code != "" {
			se.Code, se.Msg = e.Code, e.Msg
		}
		if len(se.Msg) > 200 {
			se.Msg = se.Msg[:200]
		}
		return se
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("matrix admin: unreadable answer: %w", err)
		}
	}
	return nil
}

// escapeSegment fully escapes a user ID for a path segment. PathEscape
// leaves @, = and : alone, which is legal but not the form the Matrix
// spec examples use; every homeserver decodes the full form.
func escapeSegment(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func lockPath(userID string) string {
	return "/_matrix/client/v1/admin/lock/" + escapeSegment(userID)
}

// SetLocked locks or unlocks a local account (MSC3939 via MSC4323). A
// locked account's sessions answer 401 and login is refused; unlocking
// restores it as it was. The server refuses to lock its own admins.
func (c *Client) SetLocked(ctx context.Context, userID string, locked bool) error {
	var out struct {
		Locked bool `json:"locked"`
	}
	if err := c.do(ctx, http.MethodPut, lockPath(userID), map[string]bool{"locked": locked}, &out); err != nil {
		return err
	}
	if out.Locked != locked {
		return fmt.Errorf("matrix admin: lock answer says locked=%v, asked %v", out.Locked, locked)
	}
	return nil
}

// IsLocked reports the account's lock state.
func (c *Client) IsLocked(ctx context.Context, userID string) (bool, error) {
	var out struct {
		Locked bool `json:"locked"`
	}
	if err := c.do(ctx, http.MethodGet, lockPath(userID), nil, &out); err != nil {
		return false, err
	}
	return out.Locked, nil
}

// IsAdmin reports whether userID is a server admin. known is false when
// the homeserver does not serve the endpoint (404): the caller then
// relies on its protect list and on the server refusing to lock admins.
func (c *Client) IsAdmin(ctx context.Context, userID string) (admin, known bool, err error) {
	var out struct {
		Admin bool `json:"admin"`
	}
	err = c.do(ctx, http.MethodGet,
		"/_synapse/admin/v1/users/"+escapeSegment(userID)+"/admin", nil, &out)
	if NotFound(err) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return out.Admin, true, nil
}

// LogoutAll deletes every device of the user, invalidating their access
// tokens (Synapse-compatible admin API, spec 9). It returns how many
// devices were deleted. The account itself stays and can log in again
// if the upstream revives.
func (c *Client) LogoutAll(ctx context.Context, userID string) (int, error) {
	var list struct {
		Devices []struct {
			DeviceID string `json:"device_id"`
		} `json:"devices"`
	}
	base := "/_synapse/admin/v2/users/" + escapeSegment(userID)
	if err := c.do(ctx, http.MethodGet, base+"/devices", nil, &list); err != nil {
		return 0, err
	}
	ids := make([]string, 0, len(list.Devices))
	for _, d := range list.Devices {
		if d.DeviceID != "" {
			ids = append(ids, d.DeviceID)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if err := c.do(ctx, http.MethodPost, base+"/delete_devices",
		map[string][]string{"devices": ids}, nil); err != nil {
		return 0, err
	}
	return len(ids), nil
}

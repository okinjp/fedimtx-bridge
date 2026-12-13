package matrixadmin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ErrBadCredentials is a refused Matrix password proof. It does not
// say whether the account exists: the caller shows one message for
// every refusal, so the form cannot be used to enumerate accounts.
var ErrBadCredentials = errors.New("matrix: login refused")

// VerifyPassword proves control of a Matrix account by logging in
// with m.login.password and immediately logging that device out
// again (spec 11). The password and the token it yields are used for
// this one check and never stored or logged; the returned user ID is
// the homeserver's own answer, not the typed form. user may be a full
// ID (@localpart:server), a bare localpart, or @localpart (the stray
// @ is dropped: m.id.user accepts only the first two forms).
func (c *Client) VerifyPassword(ctx context.Context, user, password string) (string, error) {
	user = strings.TrimSpace(user)
	if strings.HasPrefix(user, "@") && !strings.Contains(user, ":") {
		user = strings.TrimPrefix(user, "@")
	}
	body := map[string]any{
		"type":       "m.login.password",
		"identifier": map[string]string{"type": "m.id.user", "user": user},
		"password":   password,
		// The device exists only for this check; name it so a leftover
		// (logout failed) is recognisable in the account's device list.
		"initial_device_display_name": "fedimtx-bridge (link check)",
	}
	var out struct {
		UserID      string `json:"user_id"`
		AccessToken string `json:"access_token"`
		DeviceID    string `json:"device_id"`
	}
	status, err := c.call(ctx, http.MethodPost, "/_matrix/client/v3/login", "", body, &out)
	if err != nil {
		return "", err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return "", ErrBadCredentials
	}
	if status < 200 || status >= 300 || out.UserID == "" || out.AccessToken == "" {
		return "", fmt.Errorf("matrix: login answered HTTP %d", status)
	}
	// Give the token back at once. A failed logout does not undo the
	// proof, but it leaves a device behind, so it is reported: the
	// caller logs it and the person can remove the named device.
	if _, err := c.call(ctx, http.MethodPost, "/_matrix/client/v3/logout", out.AccessToken, map[string]any{}, nil); err != nil {
		return out.UserID, fmt.Errorf("matrix: proof logout failed: %w", err)
	}
	return out.UserID, nil
}

// call is do() without assuming the admin token: token may be empty
// (the login itself) or the short-lived proof token. The status is
// returned separately so a refused login is not an error value
// carrying the homeserver's wording about the account.
func (c *Client) call(ctx context.Context, method, path, token string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.BaseURL, "/")+path, rd)
	if err != nil {
		return 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, fmt.Errorf("matrix: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("matrix: unreadable answer: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// AssociateLine is the admin-room command that pre-approves linking
// the provider identity with this sub to an existing Matrix account
// (spec 11). One definition, used by the bridge, the CLI output and
// the tests, so the wording cannot drift between them.
func AssociateLine(providerID, userID, sub string) string {
	return fmt.Sprintf("!admin query oauth associate %s %s --claim sub=%s", providerID, userID, sub)
}

// UnassociateLine is the admin-room command that deletes every OAuth
// association of a Matrix account, pending and committed (spec 11).
// It is the only withdrawal Tuwunel offers; there is no per-provider
// form, so it also drops associations made through other providers.
func UnassociateLine(userID string) string {
	return fmt.Sprintf("!admin query oauth delete %s --force", userID)
}

// SendAdminCommand posts one command to the admin room as the admin
// token's user. Tuwunel executes admin commands from messages in that
// room; the HTTP answer only says the message was accepted, not that
// the command succeeded — its reply is another room message. Callers
// must therefore treat a sent associate as a request, and rely on
// the downstream login itself to fail visibly if the approval was
// refused (spec 11).
func (c *Client) SendAdminCommand(ctx context.Context, command string) error {
	if c.AdminRoomID == "" {
		return errors.New("matrix: admin room is not configured")
	}
	var txn [16]byte
	if _, err := rand.Read(txn[:]); err != nil {
		return err
	}
	path := "/_matrix/client/v3/rooms/" + escapeSegment(c.AdminRoomID) +
		"/send/m.room.message/" + hex.EncodeToString(txn[:])
	return c.do(ctx, http.MethodPut, path,
		map[string]string{"msgtype": "m.text", "body": command}, nil)
}

// Associate pre-approves the link of sub to userID under providerID.
func (c *Client) Associate(ctx context.Context, providerID, userID, sub string) error {
	return c.SendAdminCommand(ctx, AssociateLine(providerID, userID, sub))
}

// Unassociate deletes every OAuth association of userID.
func (c *Client) Unassociate(ctx context.Context, userID string) error {
	return c.SendAdminCommand(ctx, UnassociateLine(userID))
}

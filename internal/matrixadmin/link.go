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
	"sort"
	"strings"
	"time"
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

// OAuthDeleteLine is the admin-room command that deletes the OAuth
// sessions of a Matrix account (spec 11). Lab measurement
// (2026-12-13) showed it does not remove the sub-to-account link
// itself: the next login with the same upstream account lands on
// the same Matrix account again. There is no per-provider form, so
// it also drops sessions made through other providers.
func OAuthDeleteLine(userID string) string {
	return fmt.Sprintf("!admin query oauth delete %s --force", userID)
}

// ErrCommandRefused is the admin bot answering a command with a
// refusal. The reply text rides along for the operator; it names
// accounts and providers, never secrets.
var ErrCommandRefused = errors.New("matrix: admin command refused")

// ErrReplyTimeout is no recognisable reply from the admin bot
// within the wait. The command may still have taken effect; for
// associate, sending it again simply overwrites the pending
// approval, so a retry is harmless (spec 11).
var ErrReplyTimeout = errors.New("matrix: no reply from the admin room")

// sendAdminCommand posts one command to the admin room as the admin
// token's user and returns its event ID. Tuwunel executes admin
// commands from messages in that room; the HTTP answer only says
// the message was accepted, not that the command succeeded — its
// reply is another room message, which sendAndWait reads back.
func (c *Client) sendAdminCommand(ctx context.Context, command string) (string, error) {
	if c.AdminRoomID == "" {
		return "", errors.New("matrix: admin room is not configured")
	}
	var txn [16]byte
	if _, err := rand.Read(txn[:]); err != nil {
		return "", err
	}
	path := "/_matrix/client/v3/rooms/" + escapeSegment(c.AdminRoomID) +
		"/send/m.room.message/" + hex.EncodeToString(txn[:])
	var out struct {
		EventID string `json:"event_id"`
	}
	if err := c.do(ctx, http.MethodPut, path,
		map[string]string{"msgtype": "m.text", "body": command}, &out); err != nil {
		return "", err
	}
	if out.EventID == "" {
		return "", errors.New("matrix: admin command send answered without an event_id")
	}
	return out.EventID, nil
}

// adminBotID is the sender Tuwunel answers admin commands as.
func (c *Client) adminBotID() string {
	server := c.ServerName
	if server == "" {
		if i := strings.LastIndex(c.AdminRoomID, ":"); i >= 0 {
			server = c.AdminRoomID[i+1:]
		}
	}
	if server == "" {
		return ""
	}
	return "@conduit:" + server
}

type roomEvent struct {
	EventID string `json:"event_id"`
	Sender  string `json:"sender"`
	Type    string `json:"type"`
	TS      int64  `json:"origin_server_ts"`
	Content struct {
		MsgType string `json:"msgtype"`
		Body    string `json:"body"`
	} `json:"content"`
}

// replyMarkers are wordings only the admin bot's answer to an oauth
// command carries. A reply naming the target account is preferred;
// a marker reply naming someone else is held for a short grace in
// case it belongs to a concurrent command and ours is still coming.
var replyMarkers = []string{"Pending association", "already has", "shadowed", "Deleted"}

func hasMarker(body string) bool {
	for _, m := range replyMarkers {
		if strings.Contains(body, m) {
			return true
		}
	}
	return false
}

// sendAndWait sends command and waits for the admin bot's reply,
// returning its text. match is the account the command names; the
// reply naming it wins over a concurrent command's reply. Waiting
// is bounded by ReplyTimeout (default 8s): a refusal the bridge
// cannot see must never look like success, because the login that
// follows a refused associate silently creates a new Matrix
// account instead of landing on the existing one (lab, 2026-12-13).
func (c *Client) sendAndWait(ctx context.Context, command, match string) (string, error) {
	eventID, err := c.sendAdminCommand(ctx, command)
	if err != nil {
		return "", err
	}
	timeout := c.ReplyTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	poll := c.replyPoll
	if poll <= 0 {
		poll = 300 * time.Millisecond
	}
	grace := c.replyGrace
	if grace <= 0 {
		grace = time.Second
	}
	bot := c.adminBotID()
	deadline := time.Now().Add(timeout)
	var held string
	var heldSince time.Time
	for {
		var out struct {
			EventsAfter []roomEvent `json:"events_after"`
		}
		path := "/_matrix/client/v3/rooms/" + escapeSegment(c.AdminRoomID) +
			"/context/" + escapeSegment(eventID) + "?limit=20"
		if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
			return "", err
		}
		// Earliest first, whatever order the server chose.
		events := out.EventsAfter
		sort.Slice(events, func(i, j int) bool { return events[i].TS < events[j].TS })
		for _, ev := range events {
			if ev.Type != "m.room.message" || ev.EventID == eventID {
				continue
			}
			if bot != "" && ev.Sender != bot {
				continue
			}
			body := strings.TrimSpace(ev.Content.Body)
			if body == "" || body == command {
				continue
			}
			if match != "" && strings.Contains(body, match) {
				return body, nil
			}
			if held == "" && hasMarker(body) {
				held, heldSince = body, time.Now()
			}
		}
		if held != "" && time.Since(heldSince) >= grace {
			return held, nil
		}
		if time.Now().After(deadline) {
			if held != "" {
				return held, nil
			}
			return "", ErrReplyTimeout
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(poll):
		}
	}
}

func refused(reply string) error {
	if len(reply) > 300 {
		reply = reply[:300]
	}
	return fmt.Errorf("%w: %s", ErrCommandRefused, reply)
}

// AssociateReply pre-approves the link of sub to userID under
// providerID and returns the admin bot's reply. Success is only
// the "Pending association" answer: any other reply — notably the
// refusal when the account already has a committed OAuth session —
// is ErrCommandRefused, and no reply is ErrReplyTimeout. Callers
// must not record the link on either error (spec 11).
func (c *Client) AssociateReply(ctx context.Context, providerID, userID, sub string) (string, error) {
	reply, err := c.sendAndWait(ctx, AssociateLine(providerID, userID, sub), userID)
	if err != nil {
		return "", err
	}
	if !strings.Contains(reply, "Pending association") {
		return reply, refused(reply)
	}
	return reply, nil
}

// Associate is AssociateReply without the reply text.
func (c *Client) Associate(ctx context.Context, providerID, userID, sub string) error {
	_, err := c.AssociateReply(ctx, providerID, userID, sub)
	return err
}

// OAuthDeleteReply deletes the OAuth sessions of userID and returns
// the admin bot's reply. It does not unlink the account (see
// OAuthDeleteLine).
func (c *Client) OAuthDeleteReply(ctx context.Context, userID string) (string, error) {
	reply, err := c.sendAndWait(ctx, OAuthDeleteLine(userID), userID)
	if err != nil {
		return "", err
	}
	if !strings.Contains(reply, "Deleted") {
		return reply, refused(reply)
	}
	return reply, nil
}

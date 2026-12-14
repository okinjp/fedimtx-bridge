package matrixadmin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The password proof logs in and immediately logs that device out:
// precondition asserted by the request sequence, so a regression
// that leaves the proof device behind fails here.
func TestVerifyPasswordLogsOutAgain(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		switch r.URL.Path {
		case "/_matrix/client/v3/login":
			json.NewEncoder(w).Encode(map[string]string{
				"user_id": "@existing:example.org", "access_token": "proof-token", "device_id": "DEV1"})
		case "/_matrix/client/v3/logout":
			json.NewEncoder(w).Encode(map[string]any{})
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	})
	id, err := c.VerifyPassword(ctx, "existing", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if id != "@existing:example.org" {
		t.Errorf("user id %q", id)
	}
	if len(*got) != 2 {
		t.Fatalf("requests %v, want login then logout", *got)
	}
	login, logout := (*got)[0], (*got)[1]
	if login.auth != "" {
		t.Errorf("login carried an Authorization header: %q", login.auth)
	}
	if login.body["type"] != "m.login.password" {
		t.Errorf("login body %v", login.body)
	}
	if logout.path != "/_matrix/client/v3/logout" || logout.auth != "Bearer "+"proof"+"-token" {
		t.Errorf("logout request %+v", logout)
	}
}

// A refused proof is one generic error whatever the homeserver said,
// so the form cannot tell an unknown account from a wrong password.
func TestVerifyPasswordRefusedIsGeneric(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]string{
				"errcode": "M_FORBIDDEN", "error": "Invalid password"})
		})
		_, err := c.VerifyPassword(ctx, "nobody", "hunter2")
		if !errors.Is(err, ErrBadCredentials) {
			t.Errorf("status %d: err %v, want ErrBadCredentials", status, err)
		}
		if len(*got) != 1 {
			t.Errorf("status %d: %d requests, want just the login", status, len(*got))
		}
	}
}

// adminRoom is a fake homeserver whose admin bot answers the last
// command with replyFor(command). Sends and context reads are both
// recorded in got, in order.
func adminRoom(t *testing.T, replyFor func(command string) string) (*Client, *[]seen) {
	t.Helper()
	last := ""
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		switch {
		case r.Method == http.MethodPut:
			last, _ = s.body["body"].(string)
			json.NewEncoder(w).Encode(map[string]string{"event_id": "$cmd"})
		case strings.Contains(r.URL.Path, "/context/"):
			reply := replyFor(last)
			var after []any
			if reply != "" {
				after = append(after, map[string]any{
					"event_id": "$reply", "sender": "@conduit:example.org",
					"type": "m.room.message", "origin_server_ts": 2,
					"content": map[string]string{"msgtype": "m.text", "body": reply},
				})
			}
			json.NewEncoder(w).Encode(map[string]any{"events_after": after})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})
	c.AdminRoomID = "!adminroom:example.org"
	c.ServerName = "example.org"
	c.replyPoll = time.Millisecond
	c.replyGrace = time.Millisecond
	return c, got
}

func sends(got []seen) []seen {
	var out []seen
	for _, r := range got {
		if r.method == http.MethodPut {
			out = append(out, r)
		}
	}
	return out
}

func TestAssociateSendsAdminRoomCommand(t *testing.T) {
	c, got := adminRoom(t, func(command string) string {
		if strings.Contains(command, "oauth delete") {
			return "Deleted 1 OAuth session(s) for @existing:example.org."
		}
		return "Pending association added for @existing:example.org on provider fedi-bridge."
	})
	if err := c.Associate(ctx, "fedi-bridge", "@existing:example.org", "sub-abc"); err != nil {
		t.Fatal(err)
	}
	reply, err := c.OAuthDeleteReply(ctx, "@existing:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reply, "Deleted 1") {
		t.Errorf("delete reply %q", reply)
	}
	put := sends(*got)
	if len(put) != 2 {
		t.Fatalf("sends %v", put)
	}
	for i, want := range []string{
		"!admin query oauth associate fedi-bridge @existing:example.org --claim sub=sub-abc",
		"!admin query oauth delete @existing:example.org --force",
	} {
		r := put[i]
		if !strings.HasPrefix(r.path,
			"/_matrix/client/v3/rooms/%21adminroom%3Aexample.org/send/m.room.message/") {
			t.Errorf("send %d: %s", i, r.path)
		}
		if r.auth != "Bearer "+"admin"+"-token" || r.body["body"] != want || r.body["msgtype"] != "m.text" {
			t.Errorf("send %d: %+v", i, r)
		}
	}
	// The two sends must not share a transaction ID.
	if put[0].path == put[1].path {
		t.Errorf("same transaction path twice: %s", put[0].path)
	}
}

// The lab case (2026-12-13): the account already has a committed
// OAuth session, Tuwunel refuses the associate in the admin room,
// and the bridge must surface that refusal instead of proceeding
// to a login that silently creates a new Matrix account.
func TestAssociateRefusalIsAnError(t *testing.T) {
	c, _ := adminRoom(t, func(string) string {
		return "@existing:example.org already has 1 committed OAuth session(s); " +
			"the pending claim would be shadowed at login."
	})
	reply, err := c.AssociateReply(ctx, "fedi-bridge", "@existing:example.org", "sub-abc")
	if !errors.Is(err, ErrCommandRefused) {
		t.Fatalf("err %v, want ErrCommandRefused", err)
	}
	if !strings.Contains(reply, "already has") {
		t.Errorf("reply %q", reply)
	}
}

// No reply within the wait is an error, never success: the command
// may or may not have taken effect, and only a retry (which
// overwrites the pending approval) can settle it.
func TestAssociateReplyTimeoutIsAnError(t *testing.T) {
	c, _ := adminRoom(t, func(string) string { return "" })
	c.ReplyTimeout = 20 * time.Millisecond
	if _, err := c.AssociateReply(ctx, "fedi-bridge", "@existing:example.org", "sub-abc"); !errors.Is(err, ErrReplyTimeout) {
		t.Fatalf("err %v, want ErrReplyTimeout", err)
	}
}

// A message from someone other than the admin bot is not the
// command's answer, even if it carries the success wording.
func TestAssociateIgnoresNonBotReply(t *testing.T) {
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		if r.Method == http.MethodPut {
			json.NewEncoder(w).Encode(map[string]string{"event_id": "$cmd"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"events_after": []any{
			map[string]any{
				"event_id": "$other", "sender": "@someone:example.org",
				"type": "m.room.message", "origin_server_ts": 2,
				"content": map[string]string{"msgtype": "m.text",
					"body": "Pending association added for @existing:example.org."},
			},
		}})
	})
	c.AdminRoomID = "!adminroom:example.org"
	c.ServerName = "example.org"
	c.replyPoll = time.Millisecond
	c.ReplyTimeout = 20 * time.Millisecond
	if err := c.Associate(ctx, "fedi-bridge", "@existing:example.org", "sub-abc"); !errors.Is(err, ErrReplyTimeout) {
		t.Fatalf("err %v, want ErrReplyTimeout", err)
	}
}

func TestAssociateWithoutRoomRefused(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {})
	if err := c.Associate(ctx, "fedi-bridge", "@existing:example.org", "sub-abc"); err == nil {
		t.Fatal("associate without admin room succeeded")
	}
	if len(*got) != 0 {
		t.Errorf("requests sent: %v", *got)
	}
}

// "@localpart" is neither a full ID nor a bare localpart, so the stray
// @ is dropped before the login request; a full ID passes through.
func TestVerifyPasswordNormalisesAtLocalpart(t *testing.T) {
	for _, tc := range []struct{ typed, want string }{
		{"@existing", "existing"},
		{" existing ", "existing"},
		{"@existing:example.org", "@existing:example.org"},
	} {
		c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
			if r.URL.Path == "/_matrix/client/v3/login" {
				json.NewEncoder(w).Encode(map[string]string{
					"user_id": "@existing:example.org", "access_token": "proof-token", "device_id": "DEV1"})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{})
		})
		if _, err := c.VerifyPassword(ctx, tc.typed, "hunter2"); err != nil {
			t.Fatalf("%q: %v", tc.typed, err)
		}
		ident, _ := (*got)[0].body["identifier"].(map[string]any)
		if ident["user"] != tc.want {
			t.Errorf("typed %q: identifier user %v, want %q", tc.typed, ident["user"], tc.want)
		}
	}
}

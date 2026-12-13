package matrixadmin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// The password proof logs in and immediately logs that device out:
// precondition asserted by the request sequence, so a regression
// that leaves the proof device behind fails here.
func TestVerifyPasswordLogsOutAgain(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		switch r.URL.Path {
		case "/_matrix/client/v3/login":
			json.NewEncoder(w).Encode(map[string]string{
				"user_id": "@existing:fediu.casa", "access_token": "proof-token", "device_id": "DEV1"})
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
	if id != "@existing:fediu.casa" {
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

func TestAssociateSendsAdminRoomCommand(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		json.NewEncoder(w).Encode(map[string]string{"event_id": "$ev"})
	})
	c.AdminRoomID = "!adminroom:fediu.casa"
	if err := c.Associate(ctx, "fedi-bridge", "@existing:fediu.casa", "sub-abc"); err != nil {
		t.Fatal(err)
	}
	if err := c.Unassociate(ctx, "@existing:fediu.casa"); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 2 {
		t.Fatalf("requests %v", *got)
	}
	for i, want := range []string{
		"!admin query oauth associate fedi-bridge @existing:fediu.casa --claim sub=sub-abc",
		"!admin query oauth delete @existing:fediu.casa --force",
	} {
		r := (*got)[i]
		if r.method != "PUT" || !strings.HasPrefix(r.path,
			"/_matrix/client/v3/rooms/%21adminroom%3Afediu.casa/send/m.room.message/") {
			t.Errorf("request %d: %s %s", i, r.method, r.path)
		}
		if r.auth != "Bearer "+"admin"+"-token" || r.body["body"] != want || r.body["msgtype"] != "m.text" {
			t.Errorf("request %d: %+v", i, r)
		}
	}
	// The two sends must not share a transaction ID.
	if (*got)[0].path == (*got)[1].path {
		t.Errorf("same transaction path twice: %s", (*got)[0].path)
	}
}

func TestAssociateWithoutRoomRefused(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {})
	if err := c.Associate(ctx, "fedi-bridge", "@existing:fediu.casa", "sub-abc"); err == nil {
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
		{"@existing:fediu.casa", "@existing:fediu.casa"},
	} {
		c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
			if r.URL.Path == "/_matrix/client/v3/login" {
				json.NewEncoder(w).Encode(map[string]string{
					"user_id": "@existing:fediu.casa", "access_token": "proof-token", "device_id": "DEV1"})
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

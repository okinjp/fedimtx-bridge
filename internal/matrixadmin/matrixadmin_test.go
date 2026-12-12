package matrixadmin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var ctx = context.Background()

type seen struct {
	method, path, auth string
	body               map[string]any
}

func server(t *testing.T, h func(w http.ResponseWriter, r *http.Request, s *seen)) (*Client, *[]seen) {
	t.Helper()
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seen{method: r.Method, path: r.RequestURI, auth: r.Header.Get("Authorization")}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			json.Unmarshal(b, &s.body)
		}
		got = append(got, s)
		h(w, r, &s)
	}))
	t.Cleanup(srv.Close)
	return &Client{BaseURL: srv.URL, Token: "admin-token"}, &got
}

func TestSetLocked(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		json.NewEncoder(w).Encode(map[string]bool{"locked": s.body["locked"].(bool)})
	})
	if err := c.SetLocked(ctx, "@okin=mi.example:fediu.casa", true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetLocked(ctx, "@okin=mi.example:fediu.casa", false); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 2 {
		t.Fatalf("requests %v", *got)
	}
	first := (*got)[0]
	if first.method != "PUT" ||
		first.path != "/_matrix/client/v1/admin/lock/%40okin%3Dmi.example%3Afediu.casa" ||
		first.auth != "Bearer admin-token" || first.body["locked"] != true {
		t.Errorf("lock request %+v", first)
	}
	if (*got)[1].body["locked"] != false {
		t.Errorf("unlock request %+v", (*got)[1])
	}
}

func TestSetLockedMismatchAndError(t *testing.T) {
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		json.NewEncoder(w).Encode(map[string]bool{"locked": false})
	})
	if err := c.SetLocked(ctx, "@a:b", true); err == nil {
		t.Error("mismatched lock answer accepted")
	}
	c2, _ := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		w.WriteHeader(403)
		json.NewEncoder(w).Encode(map[string]string{"errcode": "M_FORBIDDEN", "error": "admins cannot be locked"})
	})
	err := c2.SetLocked(ctx, "@admin:b", true)
	se, ok := err.(*StatusError)
	if !ok || se.Status != 403 || se.Code != "M_FORBIDDEN" || strings.Contains(err.Error(), "admin-token") {
		t.Errorf("error %v", err)
	}
}

func TestIsAdmin(t *testing.T) {
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		json.NewEncoder(w).Encode(map[string]bool{"admin": true})
	})
	admin, known, err := c.IsAdmin(ctx, "@admin:b")
	if err != nil || !admin || !known {
		t.Errorf("admin=%v known=%v err=%v", admin, known, err)
	}
	c2, _ := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		w.WriteHeader(404)
		json.NewEncoder(w).Encode(map[string]string{"errcode": "M_UNRECOGNIZED", "error": "nope"})
	})
	admin, known, err = c2.IsAdmin(ctx, "@a:b")
	if err != nil || admin || known {
		t.Errorf("404: admin=%v known=%v err=%v", admin, known, err)
	}
}

func TestLogoutAll(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		if strings.HasSuffix(s.path, "/devices") {
			json.NewEncoder(w).Encode(map[string]any{
				"devices": []map[string]string{{"device_id": "D1"}, {"device_id": "D2"}},
				"total":   2,
			})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{})
	})
	n, err := c.LogoutAll(ctx, "@okin=mi.example:fediu.casa")
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if len(*got) != 2 || (*got)[0].method != "GET" ||
		!strings.HasSuffix((*got)[0].path, "/devices") ||
		(*got)[1].method != "POST" ||
		!strings.HasSuffix((*got)[1].path, "/delete_devices") {
		t.Fatalf("requests %+v", *got)
	}
	devs, _ := (*got)[1].body["devices"].([]any)
	if len(devs) != 2 || devs[0] != "D1" || devs[1] != "D2" {
		t.Errorf("deleted devices %v", (*got)[1].body)
	}
}

func TestLogoutAllNoDevices(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		json.NewEncoder(w).Encode(map[string]any{"devices": []any{}, "total": 0})
	})
	n, err := c.LogoutAll(ctx, "@a:b")
	if err != nil || n != 0 || len(*got) != 1 {
		t.Errorf("n=%d err=%v requests=%v", n, err, *got)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	c, got := server(t, func(w http.ResponseWriter, r *http.Request, s *seen) {
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
	})
	err := c.SetLocked(ctx, "@a:b", true)
	if !NotFound(err) && err == nil {
		t.Error("redirect accepted as success")
	}
	if se, ok := err.(*StatusError); !ok || se.Status != 302 {
		t.Errorf("err %v", err)
	}
	if len(*got) != 1 {
		t.Errorf("followed redirect: %v", *got)
	}
}

package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/keys"
)

func newHandler(t *testing.T) http.Handler {
	t.Helper()
	pemb, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "k.pem")
	os.WriteFile(p, pemb, 0o600)
	created := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ks, err := keys.Load([]keys.Source{{File: p, Created: created}})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{Discovery: NewDiscovery("https://auth.example"), Keys: ks, Now: func() time.Time { return created.Add(time.Hour) }}
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

func get(t *testing.T, h http.Handler, method, path string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(method, path, nil))
	var m map[string]any
	if rr.Header().Get("Content-Type") == "application/json" {
		if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
	}
	return rr, m
}

func TestDiscovery(t *testing.T) {
	rr, m := get(t, newHandler(t), "GET", "/.well-known/openid-configuration")
	if rr.Code != 200 || m["issuer"] != "https://auth.example" || m["jwks_uri"] != "https://auth.example/jwks" {
		t.Fatalf("bad discovery %d %v", rr.Code, m)
	}
	if m["revocation_endpoint"] != "https://auth.example/revoke" {
		t.Error("revocation_endpoint missing")
	}
	if cc := m["code_challenge_methods_supported"].([]any); len(cc) != 1 || cc[0] != "S256" {
		t.Errorf("PKCE methods %v", cc)
	}
}

func TestJWKS(t *testing.T) {
	rr, m := get(t, newHandler(t), "GET", "/jwks")
	ks := m["keys"].([]any)
	if rr.Code != 200 || len(ks) != 1 {
		t.Fatalf("bad jwks %d %v", rr.Code, m)
	}
	k := ks[0].(map[string]any)
	if k["kty"] != "RSA" || k["alg"] != "RS256" || k["kid"] == "" {
		t.Errorf("bad key %v", k)
	}
	if _, ok := k["d"]; ok {
		t.Fatal("private exponent leaked")
	}
}

func TestRevokeReturnsEmptyJSON(t *testing.T) {
	rr, m := get(t, newHandler(t), "POST", "/revoke")
	if rr.Code != 200 || len(m) != 0 || rr.Body.String() != "{}\n" {
		t.Fatalf("revoke: %d %q", rr.Code, rr.Body.String())
	}
}

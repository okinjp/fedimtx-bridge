// Package oidc serves the OpenID Provider endpoints.
package oidc

import (
	"encoding/json"
	"net/http"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/keys"
)

// Scopes and claims the bridge answers (spec 10). Unknown scopes are ignored,
// so they are not listed.
var (
	ScopesSupported = []string{"openid", "profile", "fediverse"}
	ClaimsSupported = []string{
		"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "azp",
		"name", "nickname", "preferred_username", "profile", "picture", "website", "updated_at",
		"acct", "host", "actor_uri", "software", "bot", "locked",
	}
)

// Discovery is the openid-configuration document.
type Discovery struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ResponseModesSupported            []string `json:"response_modes_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	RevocationAuthMethodsSupported    []string `json:"revocation_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ClaimsSupported                   []string `json:"claims_supported"`
	ClaimsParameterSupported          bool     `json:"claims_parameter_supported"`
	RequestParameterSupported         bool     `json:"request_parameter_supported"`
	RequestURIParameterSupported      bool     `json:"request_uri_parameter_supported"`
}

// NewDiscovery builds the document for issuer (no trailing slash).
func NewDiscovery(issuer string) Discovery {
	auth := []string{"client_secret_post", "client_secret_basic"}
	return Discovery{
		Issuer:                            issuer,
		AuthorizationEndpoint:             issuer + "/authorize",
		TokenEndpoint:                     issuer + "/token",
		UserinfoEndpoint:                  issuer + "/userinfo",
		JWKSURI:                           issuer + "/jwks",
		RevocationEndpoint:                issuer + "/revoke",
		ScopesSupported:                   ScopesSupported,
		ResponseTypesSupported:            []string{"code"},
		ResponseModesSupported:            []string{"query"},
		GrantTypesSupported:               []string{"authorization_code"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256"},
		TokenEndpointAuthMethodsSupported: auth,
		RevocationAuthMethodsSupported:    auth,
		CodeChallengeMethodsSupported:     []string{"S256"},
		ClaimsSupported:                   ClaimsSupported,
	}
}

// Handler serves the metadata endpoints. Later endpoints hang off it too.
type Handler struct {
	Discovery Discovery
	Keys      *keys.Set
	Now       func() time.Time
}

// Register adds the routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/openid-configuration", h.discovery)
	mux.HandleFunc("GET /jwks", h.jwks)
	mux.HandleFunc("POST /revoke", h.revoke)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})
}

func (h *Handler) discovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, http.StatusOK, h.Discovery)
}

func (h *Handler) jwks(w http.ResponseWriter, _ *http.Request) {
	// Short cache so a newly published key reaches verifiers quickly.
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, h.Keys.JWKS(h.Now()))
}

// revoke always answers {}: access tokens are self-contained and short lived,
// and Tuwunel parses the answer as JSON (spec 10).
func (h *Handler) revoke(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct{}{})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

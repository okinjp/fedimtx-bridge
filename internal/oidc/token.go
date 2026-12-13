package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	IDToken     string `json:"id_token"`
	Scope       string `json:"scope"`
}

// accessClaims is the body of the self-contained access token (RFC 9068
// shape). UserInfo answers from ui alone, so no state is needed.
type accessClaims struct {
	jwt.Claims
	ClientID string         `json:"client_id"`
	Scope    string         `json:"scope"`
	UserInfo map[string]any `json:"ui"`
}

type idClaims struct {
	jwt.Claims
	AZP      string `json:"azp"`
	AuthTime int64  `json:"auth_time"`
	Nonce    string `json:"nonce,omitempty"`
}

// tokenError answers a refused exchange and logs it: without this
// line a /token that was reached and refused is indistinguishable
// in the journal from one that never arrived. Only the OAuth error
// code is logged, never the code, secret, or verifier.
func tokenError(w http.ResponseWriter, status int, e, desc string) {
	slog.Info("token exchange refused", "error", e, "status", status)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": e, "error_description": desc})
}

// clientAuth accepts client_secret_post and client_secret_basic, not both.
func (p *Provider) clientAuth(r *http.Request) (*Client, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		if r.PostForm.Has("client_secret") {
			return nil, false
		}
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	cl, ok := p.Clients[id]
	if !ok || secret == "" || !cl.checkSecret(secret) {
		return nil, false
	}
	if f := r.PostForm.Get("client_id"); f != "" && f != id {
		return nil, false
	}
	return cl, true
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "bad form")
		return
	}
	cl, ok := p.clientAuth(r)
	if !ok {
		tokenError(w, http.StatusUnauthorized, "invalid_client", "")
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type", "")
		return
	}
	var c code
	if p.Code.Open(codePurpose, r.PostForm.Get("code"), &c) != nil ||
		c.ClientID != cl.ID || c.RedirectURI != r.PostForm.Get("redirect_uri") {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	// PKCE is what keeps a stolen code useless; it also makes the code single
	// use in practice for a client that discards its verifier.
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if v := r.PostForm.Get("code_verifier"); len(v) < 43 || len(v) > 128 ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != c.Challenge {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}

	now := p.now()
	scope := strings.Join(c.Scopes, " ")
	at, err := p.sign(accessClaims{
		Claims: jwt.Claims{
			Issuer: p.Issuer, Subject: c.Sub, Audience: jwt.Audience{p.Issuer},
			IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
			Expiry: jwt.NewNumericDate(now.Add(AccessTokenTTL)), ID: randomJTI(),
		},
		ClientID: cl.ID, Scope: scope, UserInfo: c.UserInfo,
	}, "at+jwt")
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	idt, err := p.sign(idClaims{
		Claims: jwt.Claims{
			Issuer: p.Issuer, Subject: c.Sub, Audience: jwt.Audience{cl.ID},
			IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(IDTokenTTL)),
		},
		AZP: cl.ID, AuthTime: c.AuthTime, Nonce: c.Nonce,
	}, "JWT")
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	slog.Info("token exchange", "client", cl.ID)
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: at, TokenType: "Bearer", ExpiresIn: int(AccessTokenTTL.Seconds()),
		IDToken: idt, Scope: scope,
	})
}

func (p *Provider) sign(claims any, typ string) (string, error) {
	k, err := p.Keys.Active(p.now())
	if err != nil {
		return "", err
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", k.ID)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k.Private}, opts)
	if err != nil {
		return "", err
	}
	return jwt.Signed(s).Claims(claims).Serialize()
}

func randomJTI() string {
	b := make([]byte, 16)
	if _, err := randRead(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	fail := func() {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
	}
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		fail()
		return
	}
	ui, err := p.verifyAccess(strings.TrimSpace(raw))
	if err != nil {
		fail()
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, ui)
}

var errToken = errors.New("invalid token")

func (p *Provider) verifyAccess(raw string) (map[string]any, error) {
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(tok.Headers) != 1 {
		return nil, errToken
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != "at+jwt" {
		return nil, errToken
	}
	now := p.now()
	for _, k := range p.Keys.Published(now) {
		if k.ID != h.KeyID {
			continue
		}
		var c accessClaims
		if err := tok.Claims(&k.Private.PublicKey, &c); err != nil {
			return nil, errToken
		}
		if err := c.Claims.ValidateWithLeeway(jwt.Expected{
			Issuer: p.Issuer, AnyAudience: jwt.Audience{p.Issuer}, Time: now,
		}, 30*time.Second); err != nil {
			return nil, errToken
		}
		if c.UserInfo == nil || c.UserInfo["sub"] != c.Subject {
			return nil, errToken
		}
		return c.UserInfo, nil
	}
	return nil, errToken
}

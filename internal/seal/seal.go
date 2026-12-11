// Package seal makes short-lived, encrypted, self-contained tokens: the
// in-progress login cookie and the authorization code (spec 10). AES-256-GCM
// with the purpose as associated data, so a value sealed for one purpose never
// opens as another.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// ErrInvalid covers a value that is malformed, forged, expired, or for
// another purpose. Callers do not need to tell these apart.
var ErrInvalid = errors.New("seal: invalid or expired")

// Sealer seals and opens values with one key.
type Sealer struct {
	aead cipher.AEAD
	now  func() time.Time
}

// New returns a Sealer for a 32-byte key.
func New(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("seal: key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: a, now: time.Now}, nil
}

// WithClock is for tests.
func (s *Sealer) WithClock(now func() time.Time) *Sealer {
	c := *s
	c.now = now
	return &c
}

type envelope struct {
	Exp int64           `json:"e"`
	V   json.RawMessage `json:"v"`
}

// Seal encrypts v, valid for ttl.
func (s *Sealer) Seal(purpose string, v any, ttl time.Duration) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	pt, err := json.Marshal(envelope{Exp: s.now().Add(ttl).Unix(), V: raw})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := s.aead.Seal(nonce, nonce, pt, []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

// Open decrypts into v.
func (s *Sealer) Open(purpose, token string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(token)
	ns := s.aead.NonceSize()
	if err != nil || len(b) < ns+s.aead.Overhead() {
		return ErrInvalid
	}
	pt, err := s.aead.Open(nil, b[:ns], b[ns:], []byte(purpose))
	if err != nil {
		return ErrInvalid
	}
	var env envelope
	if json.Unmarshal(pt, &env) != nil || s.now().Unix() >= env.Exp {
		return ErrInvalid
	}
	if json.Unmarshal(env.V, v) != nil {
		return ErrInvalid
	}
	return nil
}

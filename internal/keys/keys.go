// Package keys holds the RS256 signing keys and decides which one signs and
// which ones are published in the JWKS (spec 10: rotate every 90 days, keep the
// previous key published for 30 days after it is replaced).
package keys

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// RotateAfter is how old the active key may get before Due reports it.
	RotateAfter = 90 * 24 * time.Hour
	// KeepAfterReplaced is how long a replaced key stays in the JWKS.
	KeepAfterReplaced = 30 * 24 * time.Hour
	// Bits is the size of keys made by Generate.
	Bits = 3072
)

// Key is one signing key.
type Key struct {
	ID      string // RFC 7638 thumbprint, base64url
	Created time.Time
	Private *rsa.PrivateKey
}

// Set is every configured signing key, sorted oldest first.
type Set struct {
	keys []Key
}

// Source names a key file and when it was made.
type Source struct {
	File    string
	Created time.Time
}

// Load reads every key file.
func Load(srcs []Source) (*Set, error) {
	if len(srcs) == 0 {
		return nil, errors.New("keys: no signing keys")
	}
	s := &Set{}
	ids := map[string]bool{}
	for _, src := range srcs {
		b, err := os.ReadFile(src.File)
		if err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
		pk, err := ParsePEM(b)
		if err != nil {
			return nil, fmt.Errorf("keys: %s: %w", src.File, err)
		}
		id, err := Thumbprint(&pk.PublicKey)
		if err != nil {
			return nil, err
		}
		if ids[id] {
			return nil, fmt.Errorf("keys: %s: same key listed twice", src.File)
		}
		ids[id] = true
		s.keys = append(s.keys, Key{ID: id, Created: src.Created, Private: pk})
	}
	sort.SliceStable(s.keys, func(i, j int) bool { return s.keys[i].Created.Before(s.keys[j].Created) })
	return s, nil
}

// Active is the newest key already created at now.
func (s *Set) Active(now time.Time) (Key, error) {
	for i := len(s.keys) - 1; i >= 0; i-- {
		if !s.keys[i].Created.After(now) {
			return s.keys[i], nil
		}
	}
	return Key{}, errors.New("keys: no key is valid yet")
}

// Due reports whether the active key is older than RotateAfter.
func (s *Set) Due(now time.Time) bool {
	k, err := s.Active(now)
	return err != nil || now.Sub(k.Created) >= RotateAfter
}

// Published is the keys a verifier may meet at now: the active key, a key
// created in the future (so verifiers learn it before it signs), and every
// key replaced less than KeepAfterReplaced ago.
func (s *Set) Published(now time.Time) []Key {
	var out []Key
	for i, k := range s.keys {
		if k.Created.After(now) {
			out = append(out, k)
			continue
		}
		if i == len(s.keys)-1 || s.keys[i+1].Created.After(now) {
			out = append(out, k) // active
			continue
		}
		replaced := s.keys[i+1].Created
		if now.Sub(replaced) < KeepAfterReplaced {
			out = append(out, k)
		}
	}
	return out
}

// JWKS is the public JSON Web Key Set for Published(now).
func (s *Set) JWKS(now time.Time) jose.JSONWebKeySet {
	var set jose.JSONWebKeySet
	for _, k := range s.Published(now) {
		set.Keys = append(set.Keys, jose.JSONWebKey{
			Key:       &k.Private.PublicKey,
			KeyID:     k.ID,
			Algorithm: string(jose.RS256),
			Use:       "sig",
		})
	}
	return set
}

// ParsePEM accepts PKCS#1 and PKCS#8 RSA private keys of at least 2048 bits.
func ParsePEM(b []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	var pk *rsa.PrivateKey
	switch blk.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pk = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		r, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("not an RSA key")
		}
		pk = r
	default:
		return nil, fmt.Errorf("unexpected PEM type %q", blk.Type)
	}
	if pk.N.BitLen() < 2048 {
		return nil, fmt.Errorf("RSA key too small: %d bits", pk.N.BitLen())
	}
	return pk, nil
}

// Generate makes a new key and returns it as PKCS#8 PEM.
func Generate() ([]byte, error) {
	pk, err := rsa.GenerateKey(rand.Reader, Bits)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(pk)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint, base64url without padding.
func Thumbprint(pub *rsa.PublicKey) (string, error) {
	jwk := jose.JSONWebKey{Key: pub}
	b, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

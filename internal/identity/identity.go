// Package identity is the bridge's view of one upstream account and the OIDC
// claims made from it (spec 4 and 10).
package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"
	"time"
)

// Identity is what an upstream login yields. Values come from the most recent
// login or liveness check.
type Identity struct {
	Software  string    `json:"sw"`            // "misskey" or "mastodon" (family)
	Host      string    `json:"h"`             // canonical host: lower case, punycode
	ID        string    `json:"id"`            // upstream internal ID
	Username  string    `json:"u"`             // local username, without @host
	Name      string    `json:"n,omitempty"`   // display name as the server has it
	Picture   string    `json:"pic,omitempty"` // avatar URL
	Profile   string    `json:"pr,omitempty"`  // profile page URL
	Website   string    `json:"web,omitempty"` // first verified link
	ActorURI  string    `json:"act,omitempty"` // ActivityPub actor
	Bot       bool      `json:"bot,omitempty"` //
	Locked    bool      `json:"lk,omitempty"`  // follow requests need approval
	Birthdate string    `json:"bd,omitempty"`  // YYYY-MM-DD, Misskey only
	Locale    string    `json:"loc,omitempty"` //
	CreatedAt time.Time `json:"ca,omitzero"`   // upstream account creation
	UpdatedAt time.Time `json:"ua,omitzero"`   //
	// Token is the upstream access token. Never serialized.
	Token string `json:"-"`
}

// Acct is user@host.
func (i Identity) Acct() string { return i.Username + "@" + i.Host }

// Sub is HMAC-SHA256(key, host|id), base64url. In stateless mode it is
// computed every time; DB modes store the value made from a person's first
// account and never change it.
func Sub(key []byte, host, id string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(host))
	m.Write([]byte{'|'})
	m.Write([]byte(id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// UnlinkedHash identifies an upstream account in the unlink-cooldown
// tombstone (spec 6) without storing the account itself: HMAC-SHA256
// under the sub key, with a purpose prefix so the value never equals
// the sub the same account would produce. Without the sub key the hash
// cannot be reversed or matched to a candidate account; with the key
// and a candidate (host, id) it can be confirmed, exactly like sub.
func UnlinkedHash(key []byte, host, id string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("fedimtx-bridge/unlinked/v1|"))
	m.Write([]byte(host))
	m.Write([]byte{'|'})
	m.Write([]byte(id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// DefaultLocalpart is the default localpart template.
const DefaultLocalpart = "{user}={host}"

// Localpart fills tmpl ({user}, {host}), lower-cases it and replaces every
// character Matrix does not allow in a user ID localpart with '_'.
func Localpart(tmpl, user, host string) string {
	s := strings.NewReplacer("{user}", user, "{host}", host).Replace(tmpl)
	s = strings.ToLower(s)
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case strings.ContainsRune("._=-/+", r):
			return r
		}
		return '_'
	}, s)
}

var customEmoji = regexp.MustCompile(`:[A-Za-z0-9_+\-]+(@[A-Za-z0-9.\-]+)?:`)

func isAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// stripEmoji removes :shortcode: the way MFM reads it: not touching a letter
// or digit on either side, so "12:30:45" stays.
func stripEmoji(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range customEmoji.FindAllStringIndex(s, -1) {
		if m[0] > 0 && isAlnum(s[m[0]-1]) || m[1] < len(s) && isAlnum(s[m[1]]) {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteByte(' ')
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// DisplayName drops custom emoji shortcodes and falls back to the username.
func DisplayName(name, username string) string {
	n := strings.Join(strings.Fields(stripEmoji(name)), " ")
	if n == "" {
		return username
	}
	return n
}

// Options are the claims that are off unless configured on.
type Options struct {
	Birthdate bool
	Locale    bool
}

// Claims returns the claims for the granted scopes. sub is always present.
// username carries the Matrix localpart (Tuwunel userid_claims).
func (i Identity) Claims(sub, localpart string, scopes []string, opt Options) map[string]any {
	c := map[string]any{"sub": sub}
	has := func(s string) bool {
		for _, x := range scopes {
			if x == s {
				return true
			}
		}
		return false
	}
	set := func(k, v string) {
		if v != "" {
			c[k] = v
		}
	}
	if has("profile") {
		c["username"] = localpart
		c["name"] = DisplayName(i.Name, i.Username)
		c["nickname"] = i.Username
		c["preferred_username"] = i.Acct()
		set("profile", i.Profile)
		set("picture", i.Picture)
		set("website", i.Website)
		if !i.UpdatedAt.IsZero() {
			c["updated_at"] = i.UpdatedAt.Unix()
		}
		if opt.Birthdate {
			set("birthdate", i.Birthdate)
		}
		if opt.Locale {
			set("locale", i.Locale)
		}
	}
	if has("fediverse") {
		c["acct"] = i.Acct()
		c["host"] = i.Host
		set("actor_uri", i.ActorURI)
		set("software", i.Software)
		c["bot"] = i.Bot
		c["locked"] = i.Locked
	}
	return c
}

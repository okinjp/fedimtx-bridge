// Package config loads and validates the bridge's TOML configuration file.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Mode is where the bridge keeps state.
type Mode string

const (
	ModeStateless Mode = "stateless"
	ModeSQLite    Mode = "sqlite"
	ModePostgres  Mode = "postgres"
)

// Config is the whole configuration file. Every node gets the same file.
type Config struct {
	Server  Server   `toml:"server"`
	Keys    Keys     `toml:"keys"`
	Clients []Client `toml:"clients"`
}

type Server struct {
	// Listen is the address the HTTP server binds, such as "127.0.0.1:8080".
	Listen string `toml:"listen"`
	// Issuer is the public base URL; it is the OIDC iss and must not change.
	Issuer string `toml:"issuer"`
	Mode   Mode   `toml:"mode"`
}

// Keys points at key files kept outside the database (spec 12).
type Keys struct {
	// Signing lists RS256 keys, oldest first or in any order.
	Signing []SigningKey `toml:"signing"`
	// Each of these is a file holding 32 random bytes, base64 encoded.
	CookieKeyFile   string `toml:"cookie_key_file"`
	CodeKeyFile     string `toml:"code_key_file"`
	SubKeyFile      string `toml:"sub_key_file"`
	UpstreamKeyFile string `toml:"upstream_key_file"` // DB modes only
}

type SigningKey struct {
	File    string    `toml:"file"`
	Created time.Time `toml:"created"`
}

// Client is a statically registered downstream relying party.
type Client struct {
	ID           string   `toml:"id"`
	SecretFile   string   `toml:"secret_file"`
	RedirectURIs []string `toml:"redirect_uris"`
}

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("config: unknown keys: %s", strings.Join(keys, ", "))
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks values that do not need the key files to be read.
func (c *Config) Validate() error {
	var errs []error
	if c.Server.Listen == "" {
		c.Server.Listen = "127.0.0.1:8080"
	}
	switch c.Server.Mode {
	case "":
		c.Server.Mode = ModeStateless
	case ModeStateless, ModeSQLite, ModePostgres:
	default:
		errs = append(errs, fmt.Errorf("server.mode: unknown mode %q", c.Server.Mode))
	}
	if err := checkIssuer(c.Server.Issuer); err != nil {
		errs = append(errs, err)
	}
	if len(c.Keys.Signing) == 0 {
		errs = append(errs, errors.New("keys.signing: at least one key is required"))
	}
	for i, k := range c.Keys.Signing {
		if k.File == "" || k.Created.IsZero() {
			errs = append(errs, fmt.Errorf("keys.signing[%d]: file and created are required", i))
		}
	}
	for name, f := range map[string]string{
		"cookie_key_file": c.Keys.CookieKeyFile,
		"code_key_file":   c.Keys.CodeKeyFile,
		"sub_key_file":    c.Keys.SubKeyFile,
	} {
		if f == "" {
			errs = append(errs, fmt.Errorf("keys.%s is required", name))
		}
	}
	if c.Server.Mode != ModeStateless && c.Keys.UpstreamKeyFile == "" {
		errs = append(errs, errors.New("keys.upstream_key_file is required outside stateless mode"))
	}
	seen := map[string]bool{}
	for i, cl := range c.Clients {
		switch {
		case cl.ID == "":
			errs = append(errs, fmt.Errorf("clients[%d]: id is required", i))
		case seen[cl.ID]:
			errs = append(errs, fmt.Errorf("clients[%d]: duplicate id %q", i, cl.ID))
		}
		seen[cl.ID] = true
		if cl.SecretFile == "" {
			errs = append(errs, fmt.Errorf("clients[%d]: secret_file is required", i))
		}
		if len(cl.RedirectURIs) == 0 {
			errs = append(errs, fmt.Errorf("clients[%d]: at least one redirect_uri is required", i))
		}
		for _, r := range cl.RedirectURIs {
			if err := checkRedirect(r); err != nil {
				errs = append(errs, fmt.Errorf("clients[%d]: %w", i, err))
			}
		}
	}
	return errors.Join(errs...)
}

func checkIssuer(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("server.issuer: must be an https URL without query or fragment: %q", s)
	}
	if strings.HasSuffix(u.Path, "/") {
		return fmt.Errorf("server.issuer: must not end with a slash: %q", s)
	}
	return nil
}

// Redirect URIs are matched exactly (spec 10), so they must be absolute https.
func checkRedirect(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("redirect_uri must be an absolute https URL without fragment: %q", s)
	}
	return nil
}

// ReadSymmetricKey reads a base64 file holding exactly 32 bytes.
func ReadSymmetricKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := decodeKey(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

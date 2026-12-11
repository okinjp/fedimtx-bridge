package config

import (
	"encoding/base64"
	"fmt"
)

func decodeKey(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(s); err == nil {
			if len(k) != 32 {
				return nil, fmt.Errorf("key must be 32 bytes, got %d", len(k))
			}
			return k, nil
		}
	}
	return nil, fmt.Errorf("key is not base64")
}

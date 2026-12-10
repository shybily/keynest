package bootstrap

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/shybily/keynest/internal/i18n"
)

const (
	// passwordAlphabet omits visually ambiguous characters (0/O, 1/l/I).
	passwordAlphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	passwordLength   = 24
	secretBytes      = 32
)

// generatePassword returns a high entropy password without ambiguous characters.
func generatePassword() (string, error) {
	out := make([]byte, passwordLength)
	// Reject bytes above the largest multiple of the alphabet size to keep the
	// distribution uniform.
	limit := 256 - (256 % len(passwordAlphabet))
	buf := make([]byte, passwordLength)
	for i := 0; i < passwordLength; {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out[i] = passwordAlphabet[int(b)%len(passwordAlphabet)]
			i++
			if i == passwordLength {
				break
			}
		}
	}
	return string(out), nil
}

// generateSecret returns 32 random bytes encoded as 43 base64url characters.
func generateSecret() (string, error) {
	buf := make([]byte, secretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Banner renders the notice shown when secrets are generated for this run.
func Banner(cfg Config) string {
	separator := strings.Repeat("-", 78)
	var b strings.Builder
	b.WriteString(separator)
	b.WriteString("\n")
	b.WriteString(cfg.Lang.T(i18n.BannerTitle))
	b.WriteString("\n")
	for _, generated := range cfg.Generated {
		b.WriteString(fmt.Sprintf("  %s=%s\n", generated.Env, generated.Value))
	}
	b.WriteString("\n")
	b.WriteString(cfg.Lang.T(i18n.BannerFooter))
	b.WriteString("\n")
	b.WriteString(separator)
	b.WriteString("\n")
	return b.String()
}

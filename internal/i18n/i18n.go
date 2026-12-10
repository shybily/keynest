// Package i18n resolves the display language from the process locale and
// provides the message catalog used by the command line surface.
//
// The language is never configured by the application itself: it follows the
// standard locale variables of the current shell. English is the base language
// and the fallback for every unresolved or unsupported locale.
package i18n

import (
	"fmt"
	"os"
	"strings"
)

// Lang is a supported display language.
type Lang string

const (
	// EN is the base language and the fallback for unsupported locales.
	EN Lang = "en"
	// ZHCN is the Chinese translation.
	ZHCN Lang = "zh-CN"

	// DefaultLang is used when no locale expresses a supported language.
	DefaultLang = EN
)

// localeEnvVars is ordered by POSIX precedence.
var localeEnvVars = []string{"LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"}

// Detect reads the locale of the current process.
func Detect() Lang { return DetectFrom(os.Getenv) }

// DetectFrom resolves the display language from the given environment lookup.
//
// Values such as "zh_CN.UTF-8", "en_US.utf8" or "zh-Hans-CN" are normalised.
// "C" and "POSIX" only describe the character set, so they fall back to
// DefaultLang instead of being treated as a language choice.
func DetectFrom(getenv func(string) string) Lang {
	for _, key := range localeEnvVars {
		raw := strings.TrimSpace(getenv(key))
		if raw == "" {
			continue
		}
		// LANGUAGE may hold a colon separated priority list.
		if idx := strings.IndexByte(raw, ':'); idx >= 0 {
			raw = raw[:idx]
		}
		return Normalize(raw)
	}
	return DefaultLang
}

// Normalize maps a single locale value to a supported language.
func Normalize(raw string) Lang {
	value := strings.TrimSpace(raw)
	if idx := strings.IndexByte(value, '@'); idx >= 0 {
		value = value[:idx]
	}
	if idx := strings.IndexByte(value, '.'); idx >= 0 {
		value = value[:idx]
	}
	value = strings.ToLower(strings.ReplaceAll(value, "_", "-"))
	if strings.HasPrefix(value, "zh") {
		return ZHCN
	}
	return DefaultLang
}

// T renders a message in the receiver language, falling back to the base
// language and finally to the message identifier so output is never empty.
func (l Lang) T(id Message, args ...any) string {
	text := lookup(l, id)
	if text == "" {
		text = lookup(DefaultLang, id)
	}
	if text == "" {
		text = string(id)
	}
	if len(args) == 0 {
		return text
	}
	return fmt.Sprintf(text, args...)
}

func lookup(lang Lang, id Message) string {
	if messages, ok := catalog[lang]; ok {
		return messages[id]
	}
	return ""
}

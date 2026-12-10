package i18n

import (
	"strings"
	"testing"
)

func TestDetectFrom(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want Lang
	}{
		{name: "chinese", env: map[string]string{"LANG": "zh_CN.UTF-8"}, want: ZHCN},
		{name: "chinese dash", env: map[string]string{"LANG": "zh-Hans-CN"}, want: ZHCN},
		{name: "chinese taiwan", env: map[string]string{"LC_MESSAGES": "zh_TW.UTF-8"}, want: ZHCN},
		{name: "english", env: map[string]string{"LANG": "en_US.UTF-8"}, want: EN},
		{name: "lc_all wins", env: map[string]string{"LC_ALL": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"}, want: ZHCN},
		{name: "lc_messages wins over lang", env: map[string]string{"LC_MESSAGES": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"}, want: ZHCN},
		{name: "empty lc_all skipped", env: map[string]string{"LC_ALL": "", "LANG": "zh_CN.UTF-8"}, want: ZHCN},
		{name: "c locale falls back to default", env: map[string]string{"LANG": "C.UTF-8"}, want: DefaultLang},
		{name: "posix locale falls back to default", env: map[string]string{"LC_ALL": "POSIX"}, want: DefaultLang},
		{name: "unsupported language falls back", env: map[string]string{"LANG": "ja_JP.UTF-8"}, want: DefaultLang},
		{name: "language list uses first entry", env: map[string]string{"LANGUAGE": "zh_CN:en_US"}, want: ZHCN},
		{name: "no locale", env: map[string]string{}, want: DefaultLang},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectFrom(func(key string) string { return tc.env[key] })
			if got != tc.want {
				t.Fatalf("DetectFrom() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCatalogParity(t *testing.T) {
	base := catalog[DefaultLang]
	if len(base) == 0 {
		t.Fatal("base catalog is empty")
	}
	for lang, messages := range catalog {
		if len(messages) != len(base) {
			t.Fatalf("%s has %d messages, base has %d", lang, len(messages), len(base))
		}
		for id, text := range base {
			translated, ok := messages[id]
			if !ok {
				t.Fatalf("%s is missing %q", lang, id)
			}
			if translated == "" {
				t.Fatalf("%s has an empty message for %q", lang, id)
			}
			if got, want := strings.Count(translated, "%"), strings.Count(text, "%"); got != want {
				t.Fatalf("%s message %q has %d placeholders, base has %d", lang, id, got, want)
			}
		}
	}
}

func TestTranslateFallsBack(t *testing.T) {
	unknown := Lang("de")
	if got := unknown.T(HelpAddr); got != enMessages[HelpAddr] {
		t.Fatalf("unknown language did not fall back to base: %q", got)
	}
	if got := EN.T(Message("missing_key")); got != "missing_key" {
		t.Fatalf("missing message did not fall back to its identifier: %q", got)
	}
	if got := ZHCN.T(ErrSecretTooShort, "KEYNEST_AUTH_SECRET", "-s", 32, 16); !strings.Contains(got, "至少 32 字节") {
		t.Fatalf("formatted message missing values: %q", got)
	}
}

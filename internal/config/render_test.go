package config

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestRenderEnvironmentAndYAML(t *testing.T) {
	schema := []Field{
		{Path: "http.port", Label: "HTTP 端口", Type: "integer", Environment: "APP_PORT"},
		{Path: "database.password", Label: "数据库密码", Type: "secret", Environment: "APP_DB_PASSWORD", YAML: "database.password"},
		{Path: "feature.enabled", Label: "功能开关", Type: "boolean"},
	}
	values := map[string]any{
		"http":     map[string]any{"port": float64(8080)},
		"database": map[string]any{"password": "space # and \"quote"},
		"feature":  map[string]any{"enabled": true},
	}
	if err := ValidateDraft(Draft{Schema: schema, Values: values}); err != nil {
		t.Fatalf("ValidateDraft() error = %v", err)
	}
	env, err := RenderEnvironment(schema, values)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env, "APP_PORT=8080\n") || !strings.Contains(env, `APP_DB_PASSWORD="space # and \"quote"`) {
		t.Fatalf("unexpected environment output: %q", env)
	}
	renderedYAML, err := RenderYAML(schema, values)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		HTTP struct {
			Port int `yaml:"port"`
		} `yaml:"http"`
		Database struct {
			Password string `yaml:"password"`
		} `yaml:"database"`
		Feature struct {
			Enabled bool `yaml:"enabled"`
		} `yaml:"feature"`
	}
	if err := yaml.Unmarshal(renderedYAML, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.HTTP.Port != 8080 || decoded.Database.Password != `space # and "quote` || !decoded.Feature.Enabled {
		t.Fatalf("unexpected YAML output: %s", renderedYAML)
	}
}

func TestRenderLinesMatchesRenderers(t *testing.T) {
	schema := []Field{
		{Path: "server.port", Label: "端口", Type: "integer", Environment: "APP_PORT"},
		{Path: "server.mode", Label: "模式", Type: "enum", Options: []string{"debug", "release"}, Environment: "APP_MODE"},
		{Path: "database.pool.maxOpenConns", Label: "池上限", Type: "integer", Environment: "DB_POOL_MAX"},
		{Path: "database.password", Label: "密码", Type: "secret", Environment: "DB_PASSWORD"},
		{Path: "log.level", Label: "日志级别", Type: "string", Environment: "LOG_LEVEL"},
	}
	values := map[string]any{
		"server":   map[string]any{"port": float64(8080), "mode": "release"},
		"database": map[string]any{"pool": map[string]any{"maxOpenConns": float64(32)}, "password": "p@ss"},
		"log":      map[string]any{"level": "info"},
	}
	lines, err := RenderLines("yaml", schema, values)
	if err != nil {
		t.Fatal(err)
	}

	// 行号从 1 连续，深度等于路径段数减一。
	wantPaths := []string{
		"server", "server.port", "server.mode",
		"database", "database.pool", "database.pool.maxOpenConns", "database.password",
		"log", "log.level",
	}
	wantDepths := []int{0, 1, 1, 0, 1, 2, 1, 0, 1}
	if len(lines) != len(wantPaths) {
		t.Fatalf("got %d lines, want %d: %+v", len(lines), len(wantPaths), lines)
	}
	for i, line := range lines {
		if line.N != i+1 {
			t.Fatalf("line %d has n=%d", i, line.N)
		}
		if line.Path != wantPaths[i] {
			t.Fatalf("line %d path = %q, want %q", i, line.Path, wantPaths[i])
		}
		if line.Depth != wantDepths[i] {
			t.Fatalf("line %d depth = %d, want %d", i, line.Depth, wantDepths[i])
		}
	}
	if lines[0].Text != "server:" || lines[5].Text != "    maxOpenConns: 32" {
		t.Fatalf("unexpected text: %q / %q", lines[0].Text, lines[5].Text)
	}

	// 行数组与 RenderYAML 的键值集合必须一致（顺序允许不同）。
	rendered, err := RenderYAML(schema, values)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := yaml.Unmarshal(rendered, &decoded); err != nil {
		t.Fatal(err)
	}
	fromYAML := map[string]string{}
	flatten("", decoded, fromYAML)
	fromLines := map[string]string{}
	for _, line := range lines {
		if line.Kind != "field" {
			continue
		}
		fromLines[line.Path] = valueAfterColon(line.Text)
	}
	if len(fromYAML) != len(fromLines) {
		t.Fatalf("key set differs: yaml=%v lines=%v", fromYAML, fromLines)
	}
	for path, value := range fromYAML {
		if fromLines[path] != value {
			t.Fatalf("%s: yaml=%q lines=%q", path, value, fromLines[path])
		}
	}

	// .env 行拼起来应与 RenderEnvironment 逐字节相同。
	envLines, err := RenderLines("env", schema, values)
	if err != nil {
		t.Fatal(err)
	}
	var joined strings.Builder
	for _, line := range envLines {
		joined.WriteString(line.Text)
		joined.WriteByte('\n')
	}
	env, err := RenderEnvironment(schema, values)
	if err != nil {
		t.Fatal(err)
	}
	if joined.String() != env {
		t.Fatalf("env lines = %q, want %q", joined.String(), env)
	}
}

func TestRenderLinesKeepsUnsetFields(t *testing.T) {
	schema := []Field{
		{Path: "server.port", Label: "端口", Type: "integer", Environment: "APP_PORT"},
		{Path: "server.secret", Label: "密钥", Type: "secret", Environment: "APP_SECRET"},
	}
	lines, err := RenderLines("yaml", schema, map[string]any{"server": map[string]any{"port": float64(1)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 || lines[2].Text != "  secret:" {
		t.Fatalf("unexpected lines: %+v", lines)
	}
	envLines, err := RenderLines("env", schema, map[string]any{"server": map[string]any{"port": float64(1)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(envLines) != 2 || envLines[1].Text != `APP_SECRET=""` {
		t.Fatalf("unexpected env lines: %+v", envLines)
	}
}

func TestRenderLinesRejectsCollidingPath(t *testing.T) {
	schema := []Field{
		{Path: "database", Label: "数据库", Type: "json"},
		{Path: "database.pool.size", Label: "池大小", Type: "integer"},
	}
	if _, err := RenderLines("yaml", schema, nil); err == nil {
		t.Fatal("RenderLines() unexpectedly succeeded")
	}
}

// 模拟前端「叶子字段提升为分组」后的结构：原字段挂到 .value，新字段作为兄弟。
// 这是新增子字段的核心用例，确保提升后 YAML 仍可渲染且无父子路径冲突。
func TestRenderLinesAfterLeafUpgradedToGroup(t *testing.T) {
	schema := []Field{
		{Path: "database.pool.value", Label: "端口（原值）", Type: "integer"},
		{Path: "database.pool.size", Label: "池大小", Type: "integer"},
	}
	values := map[string]any{
		"database": map[string]any{
			"pool": map[string]any{
				"value": float64(6379),
				"size":  float64(10),
			},
		},
	}
	if err := ValidateDraft(Draft{Schema: schema, Values: values}); err != nil {
		t.Fatalf("ValidateDraft() rejected leaf-upgraded structure: %v", err)
	}
	lines, err := RenderLines("yaml", schema, values)
	if err != nil {
		t.Fatalf("RenderLines() failed after leaf upgrade: %v", err)
	}
	flat := map[string]string{}
	for _, line := range lines {
		if line.Kind == "field" {
			flat[line.Path] = valueAfterColon(line.Text)
		}
	}
	if flat["database.pool.value"] != "6379" || flat["database.pool.size"] != "10" {
		t.Fatalf("unexpected rendered lines after leaf upgrade: %+v", lines)
	}
	encoded, err := RenderYAML(schema, values)
	if err != nil {
		t.Fatalf("RenderYAML() failed after leaf upgrade: %v", err)
	}
	var decoded map[string]any
	if err := yaml.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("RenderYAML output is not valid YAML: %v", err)
	}
	pool, ok := decoded["database"].(map[string]any)["pool"].(map[string]any)
	if !ok {
		t.Fatalf("expected database.pool to be a mapping, got %T", decoded["database"])
	}
	if got := fmt.Sprint(pool["value"]); got != "6379" {
		t.Fatalf("unexpected value after leaf upgrade: %q", got)
	}
	if got := fmt.Sprint(pool["size"]); got != "10" {
		t.Fatalf("unexpected size after leaf upgrade: %q", got)
	}
}

func flatten(prefix string, node any, out map[string]string) {
	switch typed := node.(type) {
	case map[string]any:
		for key, value := range typed {
			next := key
			if prefix != "" {
				next = prefix + "." + key
			}
			flatten(next, value, out)
		}
	default:
		if text, err := scalarString(node); err == nil {
			out[prefix] = text
		}
	}
}

func valueAfterColon(text string) string {
	trimmed := strings.TrimLeft(text, " ")
	if index := strings.Index(trimmed, ": "); index >= 0 {
		return trimmed[index+2:]
	}
	return ""
}

func TestValidateDraftRejectsInvalidAndCollidingMappings(t *testing.T) {
	tests := []struct {
		name  string
		draft Draft
	}{
		{
			name: "duplicate environment variable",
			draft: Draft{Schema: []Field{
				{Path: "first", Label: "First", Type: "string", Environment: "APP_VALUE"},
				{Path: "second", Label: "Second", Type: "string", Environment: "APP_VALUE"},
			}},
		},
		{
			name: "required value missing",
			draft: Draft{Schema: []Field{
				{Path: "database.password", Label: "Password", Type: "secret", Required: true},
			}},
		},
		{
			name: "secret default",
			draft: Draft{Schema: []Field{
				{Path: "token", Label: "Token", Type: "secret", Default: "unsafe"},
			}},
		},
		{
			name: "invalid field type",
			draft: Draft{Schema: []Field{
				{Path: "value", Label: "Value", Type: "map"},
			}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateDraft(test.draft); err == nil {
				t.Fatal("ValidateDraft() unexpectedly succeeded")
			}
		})
	}
}

func TestApplyDefaultsPopulatesMissingNestedValues(t *testing.T) {
	draft := ApplyDefaults(Draft{
		Schema: []Field{
			{Path: "http.port", Label: "HTTP Port", Type: "integer", Default: 8080},
		},
	})
	if err := ValidateDraft(draft); err != nil {
		t.Fatal(err)
	}
	httpValues, ok := draft.Values["http"].(map[string]any)
	if !ok || httpValues["port"] != 8080 {
		t.Fatalf("default value was not applied: %#v", draft.Values)
	}
}
